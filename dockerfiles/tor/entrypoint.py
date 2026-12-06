"""Install the firewall before Tor starts or any tool can join the namespace.

Only UID 65532 may open ordinary outbound sockets. Tools are forced to UID 0,
without network/identity capabilities and with no-new-privileges, in separate PID/mount
namespaces. They cannot assume the Tor UID or alter this firewall.
"""
import os
import subprocess

TOR_UID = 65532


def rule(*args):
    subprocess.run(["iptables", "-w", *args], check=True)


for chain in ("OUTPUT", "FORWARD", "INPUT"):
    rule("-P", chain, "DROP")
for chain in ("OUTPUT", "FORWARD", "INPUT"):
    subprocess.run(["ip6tables", "-w", "-P", chain, "DROP"], check=True)
rule("-t", "nat", "-F", "OUTPUT")
for chain in ("OUTPUT", "FORWARD", "INPUT"):
    rule("-F", chain)
rule("-t", "nat", "-A", "OUTPUT", "-m", "owner", "--uid-owner", str(TOR_UID), "-j", "RETURN")
rule("-t", "nat", "-A", "OUTPUT", "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", "9053")
rule("-t", "nat", "-A", "OUTPUT", "-d", "127.0.0.0/8", "-p", "tcp", "-m", "multiport", "--dports", "9040,9050", "-j", "RETURN")
rule("-t", "nat", "-A", "OUTPUT", "-p", "tcp", "-j", "REDIRECT", "--to-ports", "9040")
rule("-A", "OUTPUT", "-m", "owner", "--uid-owner", str(TOR_UID), "-j", "ACCEPT")
rule("-A", "OUTPUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
rule("-A", "OUTPUT", "-d", "127.0.0.1", "-p", "tcp", "-m", "multiport", "--dports", "9040,9050", "-j", "ACCEPT")
rule("-A", "OUTPUT", "-d", "127.0.0.1", "-p", "udp", "--dport", "9053", "-j", "ACCEPT")
rule("-A", "INPUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
rule("-A", "INPUT", "-i", "lo", "-j", "ACCEPT")
rule("-A", "INPUT", "-p", "tcp", "--dport", "9050", "-j", "ACCEPT")
os.makedirs("/var/lib/awe-tor", exist_ok=True)
os.chown("/var/lib/awe-tor", TOR_UID, TOR_UID)
os.chmod("/var/lib/awe-tor", 0o700)
os.setgroups([])
os.setgid(TOR_UID)
os.setuid(TOR_UID)
os.execvp("tor", ["tor", "-f", "/opt/awe/torrc"])
