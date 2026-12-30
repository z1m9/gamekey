#!/usr/bin/env python3
import argparse, time
import gk_core

def cmd_pubkey(_): print(gk_core.public_key_b64u())

def cmd_gen(a):
    for raw in gk_core.generate_keys(a.count, a.plan, a.max_devices, a.days):
        print(gk_core.display_key(raw))

def cmd_list(_):
    conn = gk_core.db()
    for r in conn.execute("SELECT k.*, (SELECT COUNT(*) FROM bindings b WHERE b.key_id=k.id) AS devices FROM keys k ORDER BY id"):
        print(gk_core.display_key(r["key"]), r["plan"], f"{r['devices']}/{r['max_devices']}",
              "on" if r["enabled"] else "OFF",
              time.strftime("%Y-%m-%d", time.localtime(r["expires_at"])) if r["expires_at"] else "-")

def cmd_revoke(a):
    k = gk_core.normalize_key(a.key); conn = gk_core.db()
    cur = conn.execute("UPDATE keys SET enabled=0 WHERE key=?", (k,)); conn.commit()
    print("revoked" if cur.rowcount else "not found")

def cmd_bindings(a):
    k = gk_core.normalize_key(a.key); conn = gk_core.db()
    for b in conn.execute("SELECT device, bound_at, last_seen FROM bindings WHERE key_id=(SELECT id FROM keys WHERE key=?)", (k,)):
        print(b["device"], time.strftime("%Y-%m-%d", time.localtime(b["last_seen"] or b["bound_at"])))

def cmd_unbind(a):
    k = gk_core.normalize_key(a.key); conn = gk_core.db()
    conn.execute("DELETE FROM bindings WHERE device=? AND key_id=(SELECT id FROM keys WHERE key=?)", (a.device.upper(), k))
    conn.commit(); print("done")

p = argparse.ArgumentParser()
sub = p.add_subparsers(dest="cmd", required=True)
sub.add_parser("pubkey").set_defaults(fn=cmd_pubkey)
g = sub.add_parser("gen"); g.add_argument("count", type=int); g.add_argument("--plan", default="standard")
g.add_argument("--max-devices", type=int, default=1); g.add_argument("--days", type=int)
g.set_defaults(fn=cmd_gen)
sub.add_parser("list").set_defaults(fn=cmd_list)
for name, fn in (("revoke", cmd_revoke), ("bindings", cmd_bindings)):
    s = sub.add_parser(name); s.add_argument("key"); s.set_defaults(fn=fn)
u = sub.add_parser("unbind"); u.add_argument("key"); u.add_argument("device"); u.set_defaults(fn=cmd_unbind)
a = p.parse_args(); a.fn(a)
