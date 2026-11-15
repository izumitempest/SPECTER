"""Figure 3.4: entity-relationship diagram of the schema v1 data model."""

from __future__ import annotations

from svgkit import head, line, save, text

W, H = 1240, 1150
CW, CH = 340, 168


def entity(x, y, name, cols, note="", h=CH):
    out = [f'<rect x="{x}" y="{y}" width="{CW}" height="{h}" rx="6" fill="#ffffff"'
           f' stroke="#333333" stroke-width="2"/>',
           f'<rect x="{x}" y="{y}" width="{CW}" height="30" rx="6" fill="#e8edf5"'
           f' stroke="#333333" stroke-width="2"/>',
           text(x + CW / 2, y + 21, name, 17, bold=True)]
    ty = y + 50
    for col in cols:
        bold = col.endswith(" *")
        label = col[:-2] if bold else col
        out.append(text(x + 14, ty, label, 14, anchor="start", bold=bold,
                        fill="#111111" if bold else "#333333"))
        ty += 19
    if note:
        out.append(text(x + CW / 2, y + h - 10, note, 12, fill="#555555", italic=True))
    return out


def rel(x1, y1, x2, y2, c1="1", c2="n"):
    out = [f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="#5a6472"'
           f' stroke-width="1.6"/>']
    if c1:
        out.append(text(x1 + 10, y1 - 6, c1, 13, anchor="start", fill="#5a6472"))
    if c2:
        out.append(text(x2 - 10, y2 + 14, c2, 13, anchor="start", fill="#5a6472"))
    return out


p = head(W, H, "Figure 3.4  Data model, schema v1",
         "Bold columns are primary or foreign keys")

# Row 1: identity and case membership
p += entity(60, 90, "users",
            ["id *", "username  UNIQUE", "password_hash", "role  (CHECK)", "created_at"])
p += entity(460, 90, "cases",
            ["id *", "name  UNIQUE", "status  (CHECK)", "created_by  users.id",
             "created_at, updated_at"])
p += entity(860, 90, "case_members",
            ["user_id *  users.id", "case_id *  cases.id", "role_in_case  (CHECK)"])

# Row 2: evidence, work, audit
p += entity(60, 300, "images",
            ["id *", "case_id  cases.id", "path, size", "whole_image_sha256",
             "chunk_size, chunks_path", "chunks_file_sha256", "verified_copy_path",
             "stat_size, stat_mtime, stat_inode", "registered_at"],
            note="file statistics are stored but never compared", h=225)
p += entity(460, 300, "jobs",
            ["id *", "case_id  cases.id", "type, params (JSON)",
             "status  (CHECK constraint)",
             "submitted_by  users.id", "created_at, started_at,", "finished_at, error"],
            note="written by the carve path, not consulted", h=190)
p += entity(860, 300, "audit_entries",
            ["id *", "case_id  cases.id", "seq  UNIQUE (case_id, seq)", "prev_hash",
             "payload  (the JSON that is hashed)", "entry_hash", "actor, actor_role",
             "recorded_at"],
            note="entry_hash covers the payload, not the digest columns", h=215)

# Row 3: recovered content
p += entity(60, 545, "artifacts",
            ["id *", "image_id  images.id", "type, offset, length", "confidence",
             "content_sha256  blobs.sha256", "entropy_profile, flags", "carved_at"],
            note="one row per accepted recovery")
p += entity(460, 545, "blobs",
            ["sha256 *  (content address)", "storage_path", "size",
             "refcount  (starts at 1)", "status  active | lost"],
            note="recovered bytes are stored by digest")
p += entity(860, 545, "loose_files",
            ["id *", "case_id  cases.id", "filename, sha256", "signature",
             "mismatch_flag", "imported_at"])

# Row 4: derived and proposed tables
p += entity(60, 735, "triage_findings",
            ["id *", "artifact_id  artifacts.id", "kind, offset, length", "detail"])
p += entity(460, 735, "manifests",
            ["id *", "case_id  cases.id", "exported_at", "image_roots",
             "audit_head, audit_seq", "tool_version"],
            note="proposed: manifest export is not implemented")
p += entity(860, 735, "schema_version",
            ["version *", "written once at connect", "no migration runner exists"])

# Row 5: outside the database
p += entity(60, 925, "chunk sidecar file",
            ["JSON sidecar, not a table", "chunk offset and digest per 4 MiB chunk",
             "stores the per-chunk SHA-256 values"])

# Relationships
p += rel(400, 174, 460, 174)          # users -> cases
p += rel(800, 174, 860, 174)          # cases -> case_members
p += rel(520, 258, 380, 298, "", "")  # cases -> images
p += rel(700, 258, 620, 298, "", "")  # cases -> jobs
p += rel(760, 258, 980, 298, "", "")  # cases -> audit_entries
p += rel(200, 525, 200, 543)          # images -> artifacts
p += rel(400, 620, 460, 620)          # artifacts -> blobs
p += rel(180, 713, 180, 733)          # artifacts -> triage_findings
p += rel(1030, 515, 1030, 543, "", "")  # audit_entries beside loose_files
p += rel(880, 713, 620, 733, "", "")  # audit_entries -> manifests
p += line(60, 430, 40, 430)           # images -> sidecar
p += line(40, 430, 40, 1009)
p += line(40, 1009, 60, 1009)

p.append(text(W / 2, H - 20,
              "One case holds many images, each image holds many artifacts, each artifact "
              "refers to one blob, and each case holds one audit chain", 14, fill="#555555"))

svg, png = save("figure-3-4-data-model.svg", p)
print(svg, png, png.stat().st_size)