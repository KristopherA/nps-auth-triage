#!/usr/bin/env python3
"""nps_auth_triage.py - offline triage of exported Windows NPS (RADIUS) logs.

Reads IAS format, DTS XML, or database-compatible/CSV logs and writes a plain
ASCII report of suspicious authentication activity. Reads files only; never
connects to a server and never writes password values to the report.
Standard library only.
"""
import argparse
import csv
import hashlib
import io
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

VERSION = "0.1.0"

DEFAULTS = {
    "TIMEZONE": "UTC",
    "WORK_DAYS": "Mon,Tue,Wed,Thu,Fri",
    "WORK_START": "08:00",
    "WORK_END": "18:00",
    "SPRAY_USERS": "10",
    "SPRAY_WINDOW_MIN": "10",
    "SPRAY_MAX_FAILS_PER_USER": "3",
    "REPEAT_FAILS": "5",
    "REPEAT_WINDOW_MIN": "60",
    "LOCKOUT_REASONS": "account locked out",
}
INT_KEYS = ("SPRAY_USERS", "SPRAY_WINDOW_MIN", "SPRAY_MAX_FAILS_PER_USER",
            "REPEAT_FAILS", "REPEAT_WINDOW_MIN")
DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]

# Database-compatible (ODBC) field order, also used for headered CSV by name.
DB_FIELDS = [
    "ComputerName", "ServiceName", "Record-Date", "Record-Time", "Packet-Type",
    "User-Name", "Fully-Qualified-Distinguished-Name", "Called-Station-ID",
    "Calling-Station-ID", "Callback-Number", "Framed-IP-Address",
    "NAS-Identifier", "NAS-IP-Address", "NAS-Port", "Client-Vendor",
    "Client-IP-Address", "Client-Friendly-Name", "Event-Timestamp",
    "Port-Limit", "NAS-Port-Type", "Connect-Info", "Framed-Protocol",
    "Service-Type", "Authentication-Type", "Policy-Name", "Reason-Code",
]
# IAS attribute IDs that carry secret material; their values are discarded.
SECRET_ATTR_IDS = {"2", "3", "24", "33"}
SECRET_NAME = re.compile(r"password|secret|chap-challenge|ms-chap-response|state$", re.I)
REASON_TEXT = {
    "0": "success", "1": "internal error", "2": "access denied",
    "8": "no such user", "16": "authentication failure",
    "34": "account disabled", "35": "account expired",
    "36": "account locked out", "48": "did not match network policy",
    "64": "dial-in locked out",
}
PORT_TYPES = {"5": "VPN", "15": "wired", "18": "wireless", "19": "wireless"}
PACKET = {"1": "request", "2": "accept", "3": "reject", "4": "accounting",
          "11": "challenge"}


class InputError(Exception):
    pass


class Record:
    __slots__ = ("time", "user", "source", "result", "reason", "conn", "line", "file")

    def __init__(self, time, user, source, result, reason, conn, line, fname):
        self.time, self.user, self.source = time, user, source
        self.result, self.reason, self.conn = result, reason, conn
        self.line, self.file = line, fname


def ascii_safe(value):
    return "".join(c if 32 <= ord(c) < 127 else "?" for c in str(value))


# ---------------------------------------------------------------- config
def load_config(path):
    cfg = dict(DEFAULTS)
    if path:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError as exc:
            raise InputError("cannot read config: %s" % exc.strerror)
        for n, raw in enumerate(lines, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                raise InputError("config line %d: expected key=value" % n)
            key, val = (s.strip() for s in line.split("=", 1))
            key = key.upper()
            if key not in DEFAULTS:
                raise InputError("config line %d: unknown key %s" % (n, ascii_safe(key)))
            cfg[key] = val
    for k in INT_KEYS:
        if not cfg[k].isdigit() or int(cfg[k]) < 1:
            raise InputError("%s must be a positive integer" % k)
        cfg[k] = int(cfg[k])
    for k in ("WORK_START", "WORK_END"):
        try:
            cfg[k] = datetime.strptime(cfg[k], "%H:%M").time()
        except ValueError:
            raise InputError("%s must be HH:MM" % k)
    days = [d.strip().capitalize() for d in cfg["WORK_DAYS"].split(",") if d.strip()]
    if not days or any(d not in DAYS for d in days):
        raise InputError("WORK_DAYS must list day names such as Mon,Tue")
    cfg["WORK_DAYS"] = days
    try:
        cfg["tz"] = ZoneInfo(cfg["TIMEZONE"])
    except (ZoneInfoNotFoundError, ValueError):
        raise InputError("TIMEZONE is not a known IANA name")
    cfg["lockouts"] = [s.strip().lower() for s in re.split(r"[;,]", cfg["LOCKOUT_REASONS"]) if s.strip()]
    return cfg


# ---------------------------------------------------------------- parsing
def parse_time(text, tz):
    text = (text or "").strip().strip('"')
    for fmt in ("%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f", "%m/%d/%Y %I:%M:%S %p"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=tz)
        except ValueError:
            pass
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt.replace(tzinfo=tz) if dt.tzinfo is None else dt
    except ValueError:
        return None


def conn_type(port_type, tunnel_type=""):
    pt = (port_type or "").strip().strip('"').lower()
    if pt in PORT_TYPES:
        return PORT_TYPES[pt]
    if "wireless" in pt:
        return "wireless"
    if "virtual" in pt or "vpn" in pt:
        return "VPN"
    if "ethernet" in pt:
        return "wired"
    if (tunnel_type or "").strip().strip('"') not in ("", "0"):
        return "VPN"
    return "-"


def result_of(packet):
    p = (packet or "").strip().strip('"').lower()
    if p in PACKET:
        return PACKET[p]
    for word in ("accept", "reject", "discard", "accounting", "request", "challenge"):
        if word in p:
            return word
    return None


def clean(value):
    return (value or "").strip().strip('"').strip()


def build(fields, tz, line, fname):
    """fields: lower-case names -> values. Returns Record, None (ignored) or a skip reason."""
    def get(*names):
        return next((fields[n] for n in names if fields.get(n)), "")
    res = result_of(get("packet-type", "packettype", "result"))
    if res is None:
        return "unknown packet type"
    if res in ("request", "accounting", "challenge"):
        return None
    t = parse_time(get("timestamp"), tz)
    if t is None:
        t = parse_time(clean(get("record-date")) + " " + clean(get("record-time")), tz)
    if t is None:
        return "bad or missing time"
    user = clean(get("user-name", "username", "fully-qualified-user-name",
                     "fully-qualified-distinguished-name", "sam-account-name")) or "unknown"
    source = clean(get("client-ip-address", "calling-station-id", "nas-ip-address")) or "unknown"
    reason = clean(get("reason-code", "reason"))
    conn = conn_type(get("nas-port-type"), get("tunnel-type"))
    return Record(t, user, source, res, reason, conn, line, fname)


def detect_format(text):
    head = text.lstrip("\ufeff").lstrip()
    if head.startswith("<"):
        return "DTS XML"
    first = next((ln for ln in head.splitlines() if ln.strip()), "")
    low = first.lower()
    if "packet-type" in low or "user-name" in low or "packettype" in low:
        return "CSV"
    row = next(csv.reader([first]), [])
    if len(row) >= 6 and re.match(r"\d\d/\d\d/\d{4}$", row[2].strip()):
        if row[4].strip() in PACKET or "accept" in row[4].lower() or "reject" in row[4].lower():
            return "CSV"
        return "IAS"
    return None


def parse_csv_rows(text):
    rows = list(csv.reader(io.StringIO(text.lstrip("\ufeff"))))
    header, start = None, 0
    for i, row in enumerate(rows):
        if row and any(c.strip() for c in row):
            if "packet-type" in ",".join(row).lower():
                header = [c.strip() for c in row]
                start = i + 1
            break
    names = header or DB_FIELDS
    for i in range(start, len(rows)):
        row = rows[i]
        if not row or not any(c.strip() for c in row):
            continue
        fields = {name.lower(): val for name, val in zip(names, row) if not SECRET_NAME.search(name)}
        yield i + 1, fields


def parse_ias_rows(text):
    for i, row in enumerate(csv.reader(io.StringIO(text.lstrip("\ufeff")))):
        if not row or not any(c.strip() for c in row):
            continue
        if len(row) < 6:
            yield i + 1, None
            continue
        fields = {"nas-ip-address": row[0], "user-name": row[1],
                  "record-date": row[2], "record-time": row[3]}
        rest = row[6:]
        for j in range(0, len(rest) - 1, 2):
            aid, val = rest[j].strip(), rest[j + 1]
            if aid in SECRET_ATTR_IDS:
                continue
            if aid == "4136":
                fields["packet-type"] = val
            elif aid == "4142":
                fields["reason-code"] = val
            elif aid == "4108":
                fields["client-ip-address"] = val
            elif aid == "61":
                fields["nas-port-type"] = val
            elif aid == "64":
                fields["tunnel-type"] = val
            elif aid == "4129" and not clean(fields["user-name"]):
                fields["user-name"] = val
        yield i + 1, fields


def xml_fields(ev):
    fields = {}
    for child in ev:
        tag = child.tag.split("}")[-1]
        if not SECRET_NAME.search(tag):
            fields[tag.lower()] = child.text or ""
    return fields


def parse_xml_events(text):
    """Yield (line, fields or None), with the start line of each <Event>."""
    starts = [n for n, ln in enumerate(text.splitlines(), 1) if re.search(r"<Event[\s>]", ln)]
    try:
        root = ET.XML(text.lstrip("\ufeff").encode("utf-8"))
    except ET.ParseError:
        # Parse each block alone so that one bad block does not lose the file.
        blocks = list(re.finditer(r"<Event\b.*?</Event>", text, re.S))
        if not blocks:
            raise InputError("DTS XML could not be parsed")
        for b in blocks:
            line = text.count("\n", 0, b.start()) + 1
            try:
                yield line, xml_fields(ET.XML(b.group(0)))
            except ET.ParseError:
                yield line, None
        return
    events = [root] if root.tag == "Event" else list(root.iter("Event"))
    for idx, ev in enumerate(events):
        yield (starts[idx] if idx < len(starts) else idx + 1), xml_fields(ev)


def read_logs(paths, tz):
    records, skipped, inputs = [], [], []
    for path in paths:
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            raise InputError("cannot read %s: %s" % (ascii_safe(path), exc.strerror))
        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            text = data.decode("utf-16", errors="replace")
        else:
            text = data.decode("utf-8", errors="replace")
        fmt = detect_format(text)
        if fmt is None:
            raise InputError("unknown format: %s" % ascii_safe(path))
        inputs.append((path, hashlib.sha256(data).hexdigest(), fmt))
        if fmt == "DTS XML":
            rows = parse_xml_events(text)
        elif fmt == "IAS":
            rows = parse_ias_rows(text)
        else:
            rows = parse_csv_rows(text)
        for line, fields in rows:
            if fields is None:
                skipped.append((path, line, "malformed record"))
                continue
            rec = build(fields, tz, line, path)
            if isinstance(rec, str):
                skipped.append((path, line, rec))
            elif rec is not None:
                records.append(rec)
    records.sort(key=lambda r: r.time)
    return records, skipped, inputs


# ---------------------------------------------------------------- checks
def is_fail(r):
    return r.result in ("reject", "discard")


def is_lockout(r, cfg):
    if not is_fail(r):
        return False
    code = r.reason.strip().lower()
    text = REASON_TEXT.get(code, code)
    return any(l == code or l in text for l in cfg["lockouts"])


def off_hours(t, cfg):
    lt = t.astimezone(cfg["tz"])
    if DAYS[lt.weekday()] not in cfg["WORK_DAYS"]:
        return True
    return not (cfg["WORK_START"] <= lt.time() < cfg["WORK_END"])


def windows(items, minutes):
    """Yield, for each start item, the items within minutes after it (sliding window)."""
    span = timedelta(minutes=minutes)
    i = 0
    while i < len(items):
        j = i
        while j + 1 < len(items) and items[j + 1].time - items[i].time <= span:
            j += 1
        yield items[i:j + 1]
        i += 1


def fmt_t(t, cfg):
    return t.astimezone(cfg["tz"]).strftime("%Y-%m-%d %H:%M:%S")


def check_spray(records, cfg):
    by_src = defaultdict(list)
    for r in records:
        if is_fail(r):
            by_src[r.source].append(r)
    out = []
    for src, fails in sorted(by_src.items()):
        best = None
        for win in windows(fails, cfg["SPRAY_WINDOW_MIN"]):
            per_user = defaultdict(int)
            for r in win:
                per_user[r.user.lower()] += 1
            users = sorted(u for u, c in per_user.items() if c <= cfg["SPRAY_MAX_FAILS_PER_USER"])
            if len(users) >= cfg["SPRAY_USERS"] and (best is None or len(users) > len(best[1])):
                best = (win, users)
        if best:
            win, users = best
            out.append([src, fmt_t(win[0].time, cfg), fmt_t(win[-1].time, cfg), str(len(users)),
                        ", ".join(users)])
    return out


def by_user(records):
    d = defaultdict(list)
    for r in records:
        d[r.user.lower()].append(r)
    return d


def check_repeat(records, cfg):
    out = []
    for user, recs in sorted(by_user(records).items()):
        fails = [r for r in recs if is_fail(r)]
        best = None
        for win in windows(fails, cfg["REPEAT_WINDOW_MIN"]):
            if len(win) >= cfg["REPEAT_FAILS"] and (best is None or len(win) > len(best)):
                best = win
        if best:
            out.append([user, str(len(best)), fmt_t(best[0].time, cfg), fmt_t(best[-1].time, cfg),
                        ", ".join(sorted({r.source for r in best})),
                        ", ".join(sorted({r.conn for r in best}))])
    return out


def check_success_after(records, cfg):
    out = []
    span = timedelta(minutes=cfg["REPEAT_WINDOW_MIN"])
    for user, recs in sorted(by_user(records).items()):
        for k, r in enumerate(recs):
            if r.result != "accept":
                continue
            before = [f for f in recs[:k] if is_fail(f) and r.time - f.time <= span]
            if len(before) >= cfg["REPEAT_FAILS"]:
                out.append([user, fmt_t(r.time, cfg), str(len(before)), r.source, r.conn])
    return out


def check_offhours_lockout(records, cfg):
    return [[fmt_t(r.time, cfg), DAYS[r.time.astimezone(cfg["tz"]).weekday()], r.user, r.source,
             r.reason or "-", r.conn] for r in records if is_lockout(r, cfg) and off_hours(r.time, cfg)]


def check_offhours_success(records, cfg):
    return [[fmt_t(r.time, cfg), DAYS[r.time.astimezone(cfg["tz"]).weekday()], r.user, r.source,
             r.conn] for r in records if r.result == "accept" and off_hours(r.time, cfg)]


# ---------------------------------------------------------------- report
def table(headers, rows):
    if not rows:
        return ["  (none)"]
    rows = [[ascii_safe(c) for c in row] for row in rows]
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(headers)]
    def fmt(row):
        return ("  " + "  ".join(c.ljust(w) for c, w in zip(row, widths))).rstrip()
    return [fmt(headers), fmt(["-" * w for w in widths])] + [fmt(r) for r in rows]


def make_report(records, skipped, inputs, cfg, sections):
    tzname = cfg["TIMEZONE"]
    out = ["NPS AUTH TRIAGE REPORT", "======================",
           "Script version: %s" % VERSION,
           "Run time (UTC): %s" % datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
           "", "INPUTS"]
    for path, sha, fmt in inputs:
        out.append("  %s  sha256=%s  format=%s" % (ascii_safe(path), sha, fmt))
    out.append("  Records used: %d" % len(records))
    if records:
        out.append("  Time range (%s): %s to %s" % (tzname, fmt_t(records[0].time, cfg),
                                                   fmt_t(records[-1].time, cfg)))
    else:
        out.append("  Time range: (no records)")
    out += ["", "PARAMETERS"]
    for k in DEFAULTS:
        v = cfg[k]
        if k in ("WORK_START", "WORK_END"):
            v = v.strftime("%H:%M")
        elif k == "WORK_DAYS":
            v = ",".join(v)
        out.append("  %s=%s" % (k, ascii_safe(v)))
    names = ["D1 Password spraying", "D2 Repeated failures", "D3 Success after failures",
             "D4 Off-hours lockout", "D5 Off-hours success (context)"]
    out += ["", "SUMMARY"]
    for n, s in zip(names, sections):
        out.append("  %s: %d" % (n, len(s)))
    out.append("  Skipped records: %d" % len(skipped))
    heads = [
        ["Source", "First (%s)" % tzname, "Last (%s)" % tzname, "Users", "User list"],
        ["User", "Failures", "First (%s)" % tzname, "Last (%s)" % tzname, "Sources", "Connection"],
        ["User", "Accepted (%s)" % tzname, "Failures before", "Source", "Connection"],
        ["Time (%s)" % tzname, "Day", "User", "Source", "Reason", "Connection"],
        ["Time (%s)" % tzname, "Day", "User", "Source", "Connection"],
    ]
    for n, h, s in zip(names, heads, sections):
        out += ["", n.upper()] + table(h, s)
    out += ["", "SKIPPED RECORDS"]
    out += ["  %s line %d: %s" % (ascii_safe(p), ln, why) for p, ln, why in skipped] or ["  (none)"]
    out += ["", "CAVEATS",
            "  Findings are hints for review, not proof of an attack.",
            "  The script reads files only. It does not connect to a server or change the files.",
            "  Password values in the logs are never written to this report.",
            "  Log times without a zone are read as %s." % ascii_safe(tzname), ""]
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Offline triage of exported NPS (RADIUS) logs.")
    ap.add_argument("logs", nargs="+", metavar="LOGFILE")
    ap.add_argument("--config", metavar="FILE")
    ap.add_argument("--output", metavar="FILE")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2
    try:
        cfg = load_config(args.config)
        records, skipped, inputs = read_logs(args.logs, cfg["tz"])
    except InputError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    sections = [check_spray(records, cfg), check_repeat(records, cfg),
                check_success_after(records, cfg), check_offhours_lockout(records, cfg),
                check_offhours_success(records, cfg)]
    report = make_report(records, skipped, inputs, cfg, sections)
    if args.output:
        try:
            with open(args.output, "w", encoding="ascii", errors="replace") as fh:
                fh.write(report)
        except OSError as exc:
            print("error: cannot write output: %s" % exc.strerror, file=sys.stderr)
            return 2
    else:
        sys.stdout.write(report)
    return 1 if any(sections[:4]) else 0


if __name__ == "__main__":
    sys.exit(main())
