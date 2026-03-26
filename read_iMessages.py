#!/usr/bin/env python3
"""
read_imessages.py — Forensic iMessage Reader for macOS

Reads iMessages directly from the local SQLite chat.db.
Supports multi-user profile scanning, file integrity hashing,
and interactive menu-driven exploration.

Requires: Full Disk Access for your terminal app
          System Settings > Privacy & Security > Full Disk Access
"""

import sqlite3
import os
import sys
import hashlib
import json
import csv
from datetime import datetime, timezone, timedelta

# ── Constants ────────────────────────────────────────────────────────────────

APPLE_EPOCH = datetime(2001, 1, 1, tzinfo=timezone.utc)
DB_FILENAME = "chat.db"
CURRENT_USER_DB = os.path.expanduser(f"~/Library/Messages/{DB_FILENAME}")

BANNER = r"""
 ┌──────────────────────────────────────────────────────────┐
 │          iMessage Forensic Reader v1.0                   │
 │          macOS chat.db Explorer & Exporter               │
 └──────────────────────────────────────────────────────────┘
"""

# ── Utility Functions ────────────────────────────────────────────────────────

def apple_ts_to_datetime(ts):
    """Convert Apple Core Data timestamp to datetime."""
    if ts is None or ts == 0:
        return None
    try:
        if ts > 1_000_000_000_000:
            seconds = ts / 1_000_000_000
        else:
            seconds = ts
        return APPLE_EPOCH + timedelta(seconds=seconds)
    except (OverflowError, OSError):
        return None


def hash_file(filepath):
    """Compute MD5 and SHA-256 hashes for a file."""
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            while True:
                chunk = f.read(8192)
                if not chunk:
                    break
                md5.update(chunk)
                sha256.update(chunk)
        return md5.hexdigest(), sha256.hexdigest()
    except (PermissionError, FileNotFoundError) as e:
        return f"ERROR: {e}", f"ERROR: {e}"


def get_file_metadata(filepath):
    """Get file size and timestamps."""
    try:
        stat = os.stat(filepath)
        size_bytes = stat.st_size
        modified = datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
        created = datetime.fromtimestamp(stat.st_birthtime).strftime("%Y-%m-%d %H:%M:%S") if hasattr(stat, 'st_birthtime') else "N/A"
        return size_bytes, modified, created
    except Exception:
        return 0, "N/A", "N/A"


# ── Database Discovery ───────────────────────────────────────────────────────

def find_all_chat_dbs():
    """Scan /Users/ for all chat.db files across user profiles."""
    found = []
    users_dir = "/Users"
    try:
        for entry in os.listdir(users_dir):
            if entry.startswith(".") or entry in ("Shared", "Guest"):
                continue
            db_path = os.path.join(users_dir, entry, "Library", "Messages", DB_FILENAME)
            if os.path.exists(db_path):
                found.append((entry, db_path))
    except PermissionError:
        print("  [!] Permission denied scanning /Users/. Try running with sudo.")
    return found


def find_current_user_db():
    """Return chat.db for the current user."""
    user = os.environ.get("USER", "unknown")
    if os.path.exists(CURRENT_USER_DB):
        return [(user, CURRENT_USER_DB)]
    return []


# ── Display Functions ────────────────────────────────────────────────────────

def display_db_info(username, db_path):
    """Display file metadata and integrity hashes for a chat.db."""
    print(f"\n  ┌─ Database: {username} {'─' * (47 - len(username))}")
    print(f"  │")
    print(f"  │  File Path : {db_path}")
    print(f"  │  File Name : {os.path.basename(db_path)}")

    size, modified, created = get_file_metadata(db_path)
    size_str = f"{size:,} bytes ({size / (1024*1024):.2f} MB)"
    print(f"  │  File Size : {size_str}")
    print(f"  │  Created   : {created}")
    print(f"  │  Modified  : {modified}")
    print(f"  │")

    print(f"  │  [Hashing...] ", end="", flush=True)
    md5_hash, sha256_hash = hash_file(db_path)
    print("Done.")

    print(f"  │")
    print(f"  │  MD5       : {md5_hash}")
    print(f"  │  SHA-256   : {sha256_hash}")
    print(f"  │")
    print(f"  └{'─' * 62}")


# ── Database Operations ──────────────────────────────────────────────────────

def open_db(db_path):
    """Open a read-only connection to a chat.db."""
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        return conn
    except sqlite3.OperationalError as e:
        print(f"\n  [!] Cannot open {db_path}: {e}")
        print("      Grant Full Disk Access to your terminal:")
        print("      System Settings > Privacy & Security > Full Disk Access")
        return None


def list_conversations(conn):
    """List all conversations with message counts."""
    query = """
        SELECT
            h.id AS contact,
            h.service AS service,
            COUNT(m.ROWID) AS msg_count,
            MAX(m.date) AS last_date
        FROM handle h
        JOIN message m ON m.handle_id = h.ROWID
        GROUP BY h.id
        ORDER BY last_date DESC
    """
    rows = conn.execute(query).fetchall()
    print(f"\n  {'='*66}")
    print(f"   Conversations: {len(rows)} contacts found")
    print(f"  {'='*66}\n")
    print(f"   #   {'Contact':<32} {'Service':<10} {'Msgs':>6}   {'Last Active'}")
    print(f"   ──  {'─'*32} {'─'*10} {'─'*6}   {'─'*19}")
    for i, r in enumerate(rows, 1):
        dt = apple_ts_to_datetime(r["last_date"])
        ts_str = dt.strftime("%Y-%m-%d %H:%M:%S") if dt else "Unknown"
        print(f"   {i:<3} {r['contact']:<32} {r['service']:<10} {r['msg_count']:>6}   {ts_str}")
    print()
    return rows


def fetch_messages(conn, contact_filter=None, limit=None):
    """Fetch messages, optionally filtered by contact."""
    query = """
        SELECT
            m.ROWID,
            h.id AS contact,
            m.is_from_me,
            m.text,
            m.attributedBody,
            m.date,
            m.date_read,
            m.date_delivered,
            m.service,
            m.cache_has_attachments,
            m.associated_message_type
        FROM message m
        LEFT JOIN handle h ON m.handle_id = h.ROWID
    """
    params = []
    if contact_filter:
        query += " WHERE h.id LIKE ?"
        params.append(f"%{contact_filter}%")
    query += " ORDER BY m.date DESC"
    if limit:
        query += " LIMIT ?"
        params.append(limit)
    return conn.execute(query, params).fetchall()


def get_db_stats(conn):
    """Get overall database statistics."""
    total_msgs = conn.execute("SELECT COUNT(*) FROM message").fetchone()[0]
    total_handles = conn.execute("SELECT COUNT(*) FROM handle").fetchone()[0]
    total_chats = conn.execute("SELECT COUNT(*) FROM chat").fetchone()[0]
    total_attach = conn.execute("SELECT COUNT(*) FROM attachment").fetchone()[0]

    oldest = conn.execute("SELECT MIN(date) FROM message WHERE date > 0").fetchone()[0]
    newest = conn.execute("SELECT MAX(date) FROM message").fetchone()[0]

    oldest_dt = apple_ts_to_datetime(oldest)
    newest_dt = apple_ts_to_datetime(newest)

    return {
        "total_messages": total_msgs,
        "total_contacts": total_handles,
        "total_chats": total_chats,
        "total_attachments": total_attach,
        "oldest_message": oldest_dt.strftime("%Y-%m-%d %H:%M:%S") if oldest_dt else "N/A",
        "newest_message": newest_dt.strftime("%Y-%m-%d %H:%M:%S") if newest_dt else "N/A",
    }


def extract_body(row):
    """Extract message text, falling back to attributedBody."""
    if row["text"]:
        return row["text"]
    blob = row["attributedBody"]
    if blob and isinstance(blob, bytes):
        try:
            text = blob.split(b"NSString")[1] if b"NSString" in blob else blob
            decoded = text.decode("utf-8", errors="ignore")
            cleaned = "".join(c for c in decoded if c.isprintable() or c in "\n\t")
            return cleaned.strip()[:500] if cleaned.strip() else "[binary content]"
        except Exception:
            return "[binary content]"
    return "[no text / attachment]"


def print_messages(messages):
    """Pretty-print messages to stdout."""
    current_contact = None
    for msg in reversed(messages):
        contact = msg["contact"] or "Unknown"
        if contact != current_contact:
            current_contact = contact
            print(f"\n  {'─'*60}")
            print(f"   Conversation with: {contact}")
            print(f"  {'─'*60}")
        dt = apple_ts_to_datetime(msg["date"])
        ts = dt.strftime("%Y-%m-%d %H:%M") if dt else "???"
        sender = "Me" if msg["is_from_me"] else contact
        body = extract_body(msg)
        attachment = " 📎" if msg["cache_has_attachments"] else ""
        print(f"   [{ts}] {sender}: {body}{attachment}")


def export_messages(messages, fmt, outpath):
    """Export messages to CSV or JSON."""
    records = []
    for msg in messages:
        dt = apple_ts_to_datetime(msg["date"])
        records.append({
            "contact": msg["contact"] or "Unknown",
            "is_from_me": bool(msg["is_from_me"]),
            "timestamp": dt.isoformat() if dt else None,
            "text": extract_body(msg),
            "service": msg["service"],
            "has_attachment": bool(msg["cache_has_attachments"]),
        })

    if fmt == "json":
        with open(outpath, "w") as f:
            json.dump(records, f, indent=2, ensure_ascii=False)
    elif fmt == "csv":
        with open(outpath, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=records[0].keys())
            writer.writeheader()
            writer.writerows(records)
    print(f"\n  [+] Exported {len(records)} messages to {outpath}")


# ── Interactive Menu ─────────────────────────────────────────────────────────

def interactive_menu(conn, db_path):
    """Main interactive menu loop."""
    while True:
        print(f"""
  ┌──────────────────────────────────────────────────────────┐
  │                    MAIN MENU                             │
  ├──────────────────────────────────────────────────────────┤
  │  [1]  List all conversations                             │
  │  [2]  Read messages from a contact                       │
  │  [3]  Dump all messages                                  │
  │  [4]  Search messages by keyword                         │
  │  [5]  Database statistics                                │
  │  [6]  Export all messages (JSON)                          │
  │  [7]  Export all messages (CSV)                           │
  │  [8]  Re-display file info & hashes                      │
  │  [0]  Exit                                               │
  └──────────────────────────────────────────────────────────┘""")

        choice = input("\n  Select option > ").strip()

        if choice == "1":
            list_conversations(conn)

        elif choice == "2":
            contact = input("  Enter contact name/number > ").strip()
            if not contact:
                print("  [!] No contact specified.")
                continue
            try:
                limit = int(input("  Max messages (Enter=50) > ").strip() or "50")
            except ValueError:
                limit = 50
            messages = fetch_messages(conn, contact_filter=contact, limit=limit)
            if messages:
                print(f"\n  [+] Found {len(messages)} messages matching '{contact}'")
                print_messages(messages)
            else:
                print(f"\n  [!] No messages found for '{contact}'")

        elif choice == "3":
            confirm = input("  Dump ALL messages? This may be large. [y/N] > ").strip().lower()
            if confirm == "y":
                try:
                    limit = int(input("  Limit (Enter=no limit) > ").strip() or "0") or None
                except ValueError:
                    limit = None
                messages = fetch_messages(conn, limit=limit)
                print(f"\n  [+] Fetched {len(messages)} messages")
                print_messages(messages)

        elif choice == "4":
            keyword = input("  Search keyword > ").strip()
            if not keyword:
                print("  [!] No keyword specified.")
                continue
            query = """
                SELECT m.ROWID, h.id AS contact, m.is_from_me, m.text,
                       m.attributedBody, m.date, m.date_read, m.date_delivered,
                       m.service, m.cache_has_attachments, m.associated_message_type
                FROM message m
                LEFT JOIN handle h ON m.handle_id = h.ROWID
                WHERE m.text LIKE ?
                ORDER BY m.date DESC
                LIMIT 100
            """
            results = conn.execute(query, [f"%{keyword}%"]).fetchall()
            if results:
                print(f"\n  [+] Found {len(results)} messages containing '{keyword}'")
                print_messages(results)
            else:
                print(f"\n  [!] No messages found containing '{keyword}'")

        elif choice == "5":
            stats = get_db_stats(conn)
            print(f"""
  ┌─ Database Statistics ──────────────────────────────────────
  │  Total Messages    : {stats['total_messages']:,}
  │  Total Contacts    : {stats['total_contacts']:,}
  │  Total Chats       : {stats['total_chats']:,}
  │  Total Attachments : {stats['total_attachments']:,}
  │  Oldest Message    : {stats['oldest_message']}
  │  Newest Message    : {stats['newest_message']}
  └────────────────────────────────────────────────────────────""")

        elif choice == "6":
            messages = fetch_messages(conn)
            outpath = f"imessages_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            export_messages(messages, "json", outpath)

        elif choice == "7":
            messages = fetch_messages(conn)
            outpath = f"imessages_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
            export_messages(messages, "csv", outpath)

        elif choice == "8":
            display_db_info(os.environ.get("USER", "unknown"), db_path)

        elif choice == "0":
            print("\n  [*] Exiting. Stay safe.\n")
            break

        else:
            print("  [!] Invalid option.")


# ── Entry Point ──────────────────────────────────────────────────────────────

def main():
    print(BANNER)

    # ── Step 1: Profile Selection ────────────────────────────────────────
    print("  ┌──────────────────────────────────────────────────────────┐")
    print("  │  Scan Scope Selection                                    │")
    print("  ├──────────────────────────────────────────────────────────┤")
    print("  │  [A]  All user profiles on this system                   │")
    print("  │  [C]  Current user only                                  │")
    print("  └──────────────────────────────────────────────────────────┘")

    scope = input("\n  Select scope [A/C] > ").strip().lower()

    if scope == "a":
        print("\n  [*] Scanning all user profiles...")
        dbs = find_all_chat_dbs()
    else:
        print("\n  [*] Using current user profile...")
        dbs = find_current_user_db()

    if not dbs:
        print("  [!] No chat.db files found.")
        print("      Make sure you're on macOS and have Full Disk Access enabled.")
        sys.exit(1)

    # ── Step 2: Display File Info & Hashes ───────────────────────────────
    print(f"\n  [+] Found {len(dbs)} database(s):")

    for username, db_path in dbs:
        display_db_info(username, db_path)

    # ── Step 3: Select Database (if multiple) ────────────────────────────
    if len(dbs) > 1:
        print("\n  Select a database to explore:")
        for i, (user, path) in enumerate(dbs, 1):
            print(f"   [{i}] {user} — {path}")
        try:
            idx = int(input("\n  Select # > ").strip()) - 1
            if 0 <= idx < len(dbs):
                selected_user, selected_path = dbs[idx]
            else:
                print("  [!] Invalid selection, using first database.")
                selected_user, selected_path = dbs[0]
        except (ValueError, IndexError):
            selected_user, selected_path = dbs[0]
    else:
        selected_user, selected_path = dbs[0]

    # ── Step 4: Open DB & Launch Menu ────────────────────────────────────
    print(f"\n  [*] Opening database for: {selected_user}")
    conn = open_db(selected_path)
    if conn is None:
        sys.exit(1)

    print(f"  [+] Connected successfully.")
    interactive_menu(conn, selected_path)
    conn.close()


if __name__ == "__main__":
    main()
