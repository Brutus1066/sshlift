#!/usr/bin/env python3
"""Breaks `sshlift fix` in every way we could think of, on the lab machines.

Usage, next to id_lab after `lab.sh up [COPIES]`: fix_test.py [--copies N] [--old SSHLIFT] SSHLIFT [PORT...]
SSHLIFT is a Linux build with `--features faults`. Never use a real server.
"""
import argparse
import json
import os
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
parser = argparse.ArgumentParser()
parser.add_argument("--copies", type=int, default=1, help="how many sets of machines share the work")
parser.add_argument("--old", metavar="SSHLIFT", help="an earlier version, to see that its change can be undone")
parser.add_argument("program")
parser.add_argument("ports", type=int, nargs="*", default=[2202, 2203, 2204, 2205])
ARGS = parser.parse_args()
PROGRAM = os.path.abspath(ARGS.program)
CLASSICAL = ["curve25519-sha256", "ecdh-sha2-nistp256"]
OPTIONS = [
    "-i", f"{HERE}/id_lab", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
    "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
    "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=5",
]
HOME = "/var/lib/sshlift"
DROP_IN = "/etc/ssh/sshd_config.d/00-sshlift.conf"
# Debian switches some of its own timers off after their first run.
FINGERPRINT = (
    "sudo sh -c 'find /etc/ssh /etc/systemd/system \\( -type f -o -type l \\) | grep -v timers.target.wants | sort |"
    " xargs ls -ln --time-style=+; cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*' | sha256sum"
)
printing = threading.Lock()
failures = []


class Machine:
    def __init__(self, port, copy):
        self.port = port + 100 * copy
        # Each part starts and ends with a clean machine, so any machine can do any part.
        parts = [self.confirming, self.other_files, self.deadlines, self.hanging, self.each_step]
        self.parts = parts[copy::ARGS.copies]

    def command(self, *extra):
        return ["ssh", *OPTIONS, *extra, "-p", str(self.port), "lab@127.0.0.1"]

    def run(self, command, *extra, say=None, limit=90):
        try:
            done = subprocess.run(self.command(*extra) + [command], input=say or "", text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=limit)
            return done.returncode, done.stdout.replace("\r", "")
        except subprocess.TimeoutExpired:
            return -1, "timeout"

    def ok(self, command):
        code, out = self.run(command)
        if code:
            raise RuntimeError(f"{command}: {code} {out}")
        return out.strip()

    def offer(self):
        done = subprocess.run([PROGRAM, "check", f"127.0.0.1:{self.port}", "--json", "--timeout", "3"],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        return json.loads(done.stdout)["servers"][0]["all_offered"]

    def is_lifted(self):
        offer = self.offer()
        return len(offer) > 2 and offer[-2:] == CLASSICAL

    def check(self, what, good, detail=""):
        with printing:
            print(f"{self.port} {'ok  ' if good else 'FAIL'} {what}" + ("" if good else f"\n{detail}"),
                  flush=True)
        if not good:
            failures.append((self.port, what))

    def wait(self, test, seconds):
        end = time.time() + seconds
        while time.time() < end:
            if test():
                return True
            time.sleep(1)
        return False

    def fault(self, text):
        self.ok(f"echo {text} | sudo tee /run/sshlift-fault" if text else "sudo rm -f /run/sshlift-fault")

    def fix(self, limit=90):
        return self.run("sudo /usr/local/bin/sshlift fix --minutes 1", "-tt", say="yes\n", limit=limit)

    def lift(self):
        """A fix that has to work, or the rest of the scenario proves nothing."""
        code, out = self.fix()
        if code or not self.is_lifted():
            raise RuntimeError(f"fix: {code} {out}")

    def broken_fix(self, fault, limit=90):
        """A fix that has to be cut short with the undo armed."""
        self.fault(fault)
        code, out = self.fix(limit)
        time.sleep(2)  # sshd refuses logins for a moment while it reloads
        armed = self.run("systemctl is-active sshlift-undo.timer")[1].strip()
        there = self.run(f"test -e {DROP_IN}")[0] == 0
        if code == 0 or armed != "active" or there != (not fault.endswith("armed")):
            raise RuntimeError(f"{fault} did not happen: {code} {armed} {there} {out}")

    def is_clean(self):
        code, out = self.run(FINGERPRINT)
        units = self.run("systemctl list-units --all --plain --no-legend 'sshlift*'")[1].strip()
        return code == 0 and out.strip() == self.clean and not units and self.offer() == CLASSICAL

    def back_to_start(self, what, seconds=100):
        good = self.wait(self.is_clean, seconds)
        detail = "" if good else self.run(
            f"sudo ls -la /etc/ssh/sshd_config.d {HOME}; sudo cat {HOME}/state.json;"
            " systemctl list-units --all 'sshlift*'; sudo journalctl -n 30 --no-pager -u 'sshlift*'")[1]
        self.check(what, good, detail + str(self.offer()))

    def crash(self):
        """Like pulling the plug. Returns whether sshd ever offered the change again."""
        boot = self.ok("cat /proc/sys/kernel/random/boot_id")
        self.run("sudo sh -c 'echo 1 > /proc/sys/kernel/sysrq; echo b > /proc/sysrq-trigger'", limit=5)
        if not self.wait(lambda: not self.offer(), 30):
            raise RuntimeError("did not go down")
        seen = False
        for _ in range(400):
            offer = self.offer()
            seen = seen or len(offer) > 2
            if offer:
                code, now = self.run("cat /proc/sys/kernel/random/boot_id", limit=15)
                if code == 0 and now.strip() != boot:
                    return seen
            time.sleep(0.2)
        raise RuntimeError("did not come back")

    def put(self, file, path):
        with open(file, "rb") as program:
            subprocess.run(self.command() + [f"sudo tee {path} >/dev/null; sudo chmod 755 {path}"],
                           stdin=program, check=True)

    def prepare(self):
        # Fresh machines need a moment to start.
        if not self.wait(lambda: self.run("cloud-init status --wait")[0] in (0, 2), 180):
            raise RuntimeError("did not start")
        self.put(PROGRAM, "/usr/local/bin/sshlift")
        self.ok("echo 'KexAlgorithms " + ",".join(CLASSICAL) + "' |"
                " sudo tee /etc/ssh/sshd_config.d/10-hardening.conf; sudo systemctl reload ssh")
        time.sleep(2)
        self.clean = self.ok(FINGERPRINT)
        self.check("starts without post-quantum", self.offer() == CLASSICAL, self.offer())

        code, out = self.run("sudo /usr/local/bin/sshlift fix --dry-run")
        self.check("dry run changes nothing", code == 0 and "Dry run" in out and self.is_clean(), out)
        code, out = self.run("sudo /usr/local/bin/sshlift fix", say="yes\n")
        self.check("no terminal, no change", code == 2 and "Nothing was changed" in out and self.is_clean(), out)
        code, out = self.run("/usr/local/bin/sshlift fix")
        self.check("needs root", code == 2 and "sudo" in out, out)

    def confirming(self):
        control = f"/tmp/lab-{self.port}-{os.getpid()}"
        old = subprocess.Popen(self.command("-M", "-S", control) + ["sleep 100000"], stdin=subprocess.DEVNULL)
        # And a window that is still asking for a password during the change.
        slow = f"{HERE}/slow-{self.port}"
        for name in (slow, slow + ".pub"):
            if os.path.exists(name):
                os.remove(name)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "secret", "-f", slow], check=True)
        with open(slow + ".pub") as key:
            self.run("cat >> ~/.ssh/authorized_keys", say=key.read())
        with open(slow + ".sh", "w") as script:
            for line in ("#!/bin/sh", "sleep 25", "echo secret"):
                print(line, file=script)
        os.chmod(slow + ".sh", 0o700)
        prompt = subprocess.Popen(
            ["ssh", "-i", slow, *OPTIONS[2:4], *OPTIONS[6:], "-p", str(self.port), "lab@127.0.0.1",
             f"sudo {HOME}/sshlift keep"],
            env={**os.environ, "SSH_ASKPASS": slow + ".sh", "SSH_ASKPASS_REQUIRE": "force"},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        time.sleep(2)
        code, out = self.fix()
        self.check("fix", code == 0 and self.is_lifted(), out)
        code, out = self.run("sudo /usr/local/bin/sshlift fix", "-tt", say="yes\n")
        self.check("second fix refused", code == 2, out)
        code, out = self.run(f"sudo {HOME}/sshlift keep", "-S", control)
        self.check("old connection cannot confirm", code == 2 and "older" in out, out)
        with open(f"{HERE}/id_lab") as key:
            self.run("umask 077; cat > /tmp/id", say=key.read())
        inner = "ssh -i /tmp/id -o BatchMode=yes -o StrictHostKeyChecking=no -o LogLevel=ERROR lab@127.0.0.1"
        code, out = self.run(f"{inner} sudo {HOME}/sshlift keep")
        self.check("the server cannot confirm itself", code == 2 and "itself" in out, out)
        code, out = self.run(f"sudo systemd-run -q --wait --pipe {HOME}/sshlift keep")
        self.check("a service cannot confirm", code == 2 and "not an SSH" in out, out)
        out = prompt.communicate(timeout=60)[0]
        self.check("a waiting password prompt cannot confirm", prompt.returncode == 2 and "older" in out, out)
        code, out = self.run(f"sudo {HOME}/sshlift keep", "-tt")
        self.check("new login confirms", code == 0 and "Confirmed" in out, out)
        time.sleep(75)
        self.check("stays after the deadline", self.is_lifted(), self.offer())
        code, out = self.run("sudo sshlift status")
        self.check("status says what is offered", code == 0 and "confirmed" in out and "now it offers " in out, out)
        self.check("old session survived", old.poll() is None)
        old.kill()
        self.crash()
        self.check("stays after a crash", self.is_lifted(), self.offer())
        code, out = self.run(f"sudo {HOME}/sshlift undo")
        self.check("undo later", code == 0, out)
        self.back_to_start("everything as before", 15)

    def deadlines(self):
        code, out = self.fix()
        self.check("fix again", code == 0 and self.is_lifted(), out)
        self.back_to_start("undone at the deadline")
        code, out = self.run(f"sudo {HOME}/sshlift keep")
        self.check("too late to confirm", code == 2 and "too late" in out, out)

        self.lift()
        self.run("sudo sh -c 'systemctl stop ssh.socket ssh.service' 2>/dev/null", limit=20)
        self.back_to_start("sshd stopped: started and undone")
        self.run("systemctl is-enabled ssh.socket && sudo systemctl restart ssh.socket")

        self.lift()
        self.check("crash while waiting: never offered again", not self.crash())
        self.back_to_start("crash while waiting: undone", 30)

        self.lift()
        self.run(f"echo broken | sudo tee {HOME}/state.json")
        self.back_to_start("damaged notes: still undone")
        code, out = self.run("sudo sshlift status")
        self.check("damaged notes: usable again", code == 0, out)
        self.lift()
        self.run(f"echo broken | sudo tee {HOME}/state.json")
        code, out = self.run("sudo sshlift undo")
        self.check("damaged notes: undo by hand", code == 0, out)
        self.back_to_start("damaged notes: all undone", 15)

    def each_step(self):
        """Failing and dying at each step."""
        for place in ["armed", "written", "reloaded"]:
            self.fault(f"fail:{place}")
            code, out = self.fix()
            self.check(f"failure when {place} is reported", code == 2, out)
            self.back_to_start(f"failure when {place}: undone at once", 15)
            self.broken_fix(f"kill:{place}")
            self.fault("")
            self.back_to_start(f"killed when {place}: undone")

    def hanging(self):
        self.broken_fix("hang:written", 10)
        self.check("crash halfway: never offered again", not self.crash())
        self.back_to_start("crash halfway: undone", 30)
        self.broken_fix("hang:reloaded", 10)
        self.fault("")
        self.back_to_start("hanging fix: undone", 170)
        self.lift()
        self.fault("kill:removed")
        died = self.wait(lambda: "ABRT" in self.run("sudo journalctl -b --no-pager -u sshlift-undo.service -n 8")[1], 100)
        self.check("the undo was killed", died and not self.is_clean())
        self.fault("")
        self.back_to_start("undo killed halfway: tried again", 60)
        self.lift()
        self.fault("kill:kept")
        code, out = self.run(f"sudo {HOME}/sshlift keep")
        self.check("keep was killed", code not in (0, 1, 2), out)
        self.fault("")
        time.sleep(80)
        self.check("killed just after confirming: stays", self.is_lifted(), self.offer())
        self.run(f"sudo {HOME}/sshlift undo")
        self.back_to_start("and can be undone", 15)

    def other_files(self):
        self.lift()
        self.run(f"echo '# mine' | sudo tee -a {DROP_IN}")
        code, out = self.run(f"sudo {HOME}/sshlift undo")
        self.check("an edited file is left alone", code == 1 and self.run(f"test -e {DROP_IN}")[0] == 0, out)
        self.run(f"sudo rm {DROP_IN}; sudo {HOME}/sshlift undo")
        self.back_to_start("undo after removing it by hand", 15)

        # An edit that nobody loaded yet. It must not ride along with our reload.
        pending = "/etc/ssh/sshd_config.d/20-pending.conf"
        self.ok(f"echo 'AllowUsers nobody' | sudo tee {pending}; sudo touch -d 2020-01-01 {pending};"
                " sudo systemctl daemon-reload")
        code, out = self.run("sudo sshlift fix", "-tt", say="yes\n")
        self.check("unread edit: refused", code == 2 and "changed after sshd" in out, out)
        self.check("unread edit: still not active", self.run("true")[0] == 0)
        self.ok(f"sudo rm {pending}; sudo systemctl reload ssh")
        time.sleep(2)
        self.lift()
        self.ok("sudo mkdir -p -m 700 /root/.ssh; sudo cp ~/.ssh/authorized_keys /root/.ssh/")
        root = [part.replace("lab@", "root@") for part in self.command()]
        done = subprocess.run(root + [f"{HOME}/sshlift keep"], stdin=subprocess.DEVNULL, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.check("root can confirm", done.returncode == 0, done.stdout)
        self.ok(f"echo 'AllowUsers nobody' | sudo tee {pending}")
        code, out = self.run("sudo sshlift undo")
        self.check("unread edit: later undo refused too", code == 2 and self.is_lifted(), out)
        self.ok(f"sudo rm {pending}; sudo systemctl reload ssh")
        time.sleep(2)
        self.ok("sudo sshlift undo")
        self.back_to_start("and then undone", 15)

        # The same edit, in a file that another Include line names.
        extra = "/etc/ssh/extra.d/20-pending.conf"
        self.ok("sudo cp -p /etc/ssh/sshd_config /root/kept; sudo mkdir /etc/ssh/extra.d;"
                f" echo '# mine' | sudo tee {extra}; echo 'Include extra.d/*.conf' | sudo tee -a /etc/ssh/sshd_config;"
                " sudo systemctl reload ssh")
        time.sleep(2)
        code, out = self.run("sudo sshlift fix --dry-run")
        self.check("included file already read: allowed", code == 0 and "Dry run" in out, out)
        self.ok(f"echo 'AllowUsers nobody' | sudo tee {extra}")
        code, out = self.run("sudo sshlift fix", "-tt", say="yes\n")
        self.check("unread edit in an included file: refused", code == 2 and extra in out, out)
        self.check("unread edit in an included file: still not active", self.run("true")[0] == 0)
        self.ok("sudo rm -r /etc/ssh/extra.d; sudo cp -p /root/kept /etc/ssh/sshd_config; sudo systemctl reload ssh")
        time.sleep(2)

        # sshd lists its IPv6 address also when IPv6 is off.
        off = "for i in all default lo; do sudo sysctl -qw net.ipv6.conf.$i.disable_ipv6=%d; done; sudo systemctl restart ssh"
        self.ok(off % 1)
        time.sleep(2)
        self.lift()
        code, out = self.run("sudo sshlift undo")
        self.check("IPv6 off: fixed and undone", code == 0 and self.offer() == CLASSICAL, out)
        self.ok(off % 0)
        time.sleep(2)

        # Files that are read before ours, by name.
        early = "/etc/ssh/sshd_config.d/00-early.conf"
        self.ok(f"echo 'KexAlgorithms {','.join(CLASSICAL)}' | sudo tee {early}; sudo systemctl reload ssh")
        time.sleep(2)
        code, out = self.run("sudo sshlift fix --dry-run")
        self.check("an earlier file wins: refused before any change", code == 2 and early in out, out)
        self.ok(f"sudo rm {early}; sudo systemctl reload ssh")
        time.sleep(2)

        # Options for sshd from a file of their own.
        extra = "/etc/systemd/system/ssh.service.d"
        self.ok(f"sudo mkdir {extra}; printf '[Service]\\nEnvironmentFile=-/etc/default/more\\n' |"
                f" sudo tee {extra}/more.conf; sudo systemctl daemon-reload")
        code, out = self.run("sudo sshlift fix --dry-run")
        self.check("options from another file: refused", code == 2 and "/etc/default/more" in out, out)
        self.ok(f"sudo rm -r {extra}; sudo systemctl daemon-reload")

        if ARGS.old:
            # A change that an earlier version made and confirmed.
            self.put(ARGS.old, "/usr/local/bin/sshlift-old")
            code, out = self.run("sudo sshlift-old fix", "-tt", say="yes\n")
            confirmed = self.run(f"sudo {HOME}/sshlift keep")[0]
            self.check("an earlier version: fixed and kept", (code, confirmed) == (0, 0) and self.is_lifted(), out)
            code, out = self.run("sudo sshlift status")
            self.check("an earlier version: understood", code == 0 and "confirmed" in out, out)
            code, out = self.run("sudo sshlift undo")
            self.check("an earlier version: undone", code == 0, out)
            self.back_to_start("an earlier version: all as before", 15)

        # What a fix that dies while writing leaves behind.
        self.lift()
        self.ok("sudo touch /etc/ssh/sshd_config.d/.00-sshlift.conf.new")
        self.ok("sudo sshlift undo")
        self.back_to_start("a half-written file is removed too", 15)

        self.run("sudo cp -p /etc/ssh/sshd_config /root/kept; sudo sed -i '1i KexAlgorithms "
                 + ",".join(CLASSICAL) + "' /etc/ssh/sshd_config; sudo systemctl reload ssh")
        time.sleep(2)
        code, out = self.run("sudo /usr/local/bin/sshlift fix", "-tt", say="yes\n")
        self.check("main file wins: refused", code == 2 and "line 1" in out, out)
        self.ok("sudo cp -p /root/kept /etc/ssh/sshd_config; sudo systemctl reload ssh")
        self.back_to_start("the end", 15)

    def guarded(self):
        try:
            self.prepare()
            for part in self.parts:
                part()
        except Exception as error:  # a broken machine must not hide the others
            self.check("the test itself", False, repr(error))


threads = [threading.Thread(target=Machine(port, copy).guarded)
           for copy in range(ARGS.copies) for port in ARGS.ports]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
print(f"\n{len(failures)} failed" if failures else "\nall passed")
sys.exit(bool(failures))
