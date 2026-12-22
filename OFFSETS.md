# Offsets — How to Find Each One

Every value in `src/config/offsets.h` must be dumped against the exact
Warzone build you'll run against. This file is the recipe. **Do not paste
offsets from pastebins.** The IW engine reshuffles struct layout and
re-keys pointer encryption every patch, so stale offsets either crash or,
worse, point at junk memory that looks plausible and gives you ESP boxes
over nothing.

Tools assumed: IDA Pro (or Ghidra) with the exact `cod.exe` of your target
build, ReClass.NET attached to a running match, Cheat Engine for live
scans when IDA xrefs are ambiguous.

Record the build tag in `offsets.h::BuildTag::label` along with the exact
`SizeOfImage` the resolver should see. The resolver refuses to start on a
module-size mismatch.

---

## 1. `refdef` and view-projection matrix

The refdef holds the current frame's view-proj matrix, viewport size and
FOV. IW titles call this `refdef_t` internally.

**Approach A — Cheat Engine, looking for a known-good matrix**

1. Load into a match, pick a reference point in the world you can walk
   past (a specific building corner).
2. In CE, **Find out what addresses this instruction accesses** on a vertex
   shader constant buffer upload (any `movups` targeting a `float[16]`
   around XMM register use). You want the CPU-side source, not the GPU
   buffer.
3. The source address is inside `refdef`. Scan upward in ReClass for the
   containing struct boundary (a field around offset +0x0 that stays
   stable across frames, usually a pointer to the render context).
4. Record the address, subtract module base → `refdef` RVA. The 64-byte
   float[16] inside it → `refdef_view_matrix` (offset within refdef).

**Approach B — IDA, from strings**

Search for `fov_vert`, `cg_fov`, `cl_paused` or similar cvar names in the
executable. Follow xrefs to the callbacks that read them; they usually
write to refdef fields nearby.

**Verify**: hook W2S against a few known world positions (your own feet,
the spawn point) and confirm the projected pixel matches what you see.

Fields to fill:

- `refdef`                 — RVA of the struct
- `refdef_view_matrix`     — offset within the struct, row-major float[16]
- `refdef_fov`             — float, 1..179
- `refdef_width`           — int, pixels
- `refdef_height`          — int, pixels

---

## 2. `local_client_index`

The index of the local player inside the entity array. Small int, changes
per match.

**Approach**: in CE, find your own health (take damage, scan for
decreased). The entity that owns that health is your local player. Note
its index within the entity array. Then scan for that integer value to
find all globals that hold it — one of them sits in the client state
block and is the authoritative `local_client_index`.

Verify after a death + respawn (index usually stays the same per match
but can change between matches / spectators).

---

## 3. `client_info_array`

Table of per-client info (names, teams). Usually a packed array with
stride ≈ 0x400–0x800 bytes.

**Approach**: find your own in-game name (CE string scan, ASCII). The
match is inside one entry of this array. `stride` is `(addr of your name
entry) – (addr of entry 0)`. Entry 0 is at RVA `client_info_array`.

Fields:

- `client_info_array`      — RVA of entry 0
- `client_info_stride`     — bytes between consecutive entries
- `client_info_name`       — offset inside entry to char[]
- `client_info_team`       — offset inside entry to int
- `client_info_valid`      — offset inside entry to int/byte (0 = empty slot)
- `client_info_name_size`  — bytes of the name buffer (usually 32)

---

## 4. Entity array and `entity_array_encrypted`

IW titles since MW2019 **encrypt the entity-array pointer**. The global
at the known RVA holds an obfuscated qword; the game decrypts it inside
a small routine right before iterating entities.

**Finding the encrypted global**:

1. In IDA, xref the known `refdef` or `cl_paused` globals. One of the
   nearby functions is the per-frame client update, which iterates
   entities. That function dereferences the encrypted global.
2. The instruction loading the global is a single `mov rax, [rip+offset]`
   followed by a handful of XOR/ROL/SUB ops against other globals. That
   sequence is the decrypt.

**Transcribing the decrypt**: port the asm verbatim into
`decrypt_entity_array_ptr()` in `src/game/game.cpp`. The "keys" are reads
from other globals through the `mem::Reader` — do not hard-code them.

Set `entity_array_encrypted = true`. If you confirm the current build
uses a plain pointer (rare, happens on some LTS branches), set it to
`false` and leave the identity `decrypt_entity_array_ptr`.

**Layout fields**:

- `entity_array`    — RVA of the encrypted qword (or plain pointer)
- `entity_stride`   — bytes per entity (dump two consecutive entity
                      addresses from ReClass and subtract)
- `entity_max_count`— safe upper bound (200 is fine for Warzone)

---

## 5. Entity fields

Attach ReClass to the game, point at `base + entity_stride * N` for a
known-alive player, and walk fields:

- `entity_pos`        — Vec3 world position. Watch it update as the
                        player moves; sanity-check magnitudes.
- `entity_team`       — int. 0, 1, 2 are the usual team ids. Compare
                        against teammates.
- `entity_health`     — int. 0..max_health. Verify by taking damage.
- `entity_max_health` — int. 100/150/250 depending on gametype.
- `entity_valid`      — byte or int. 0 on empty/dead slots.
- `entity_dead`       — byte or int. 1 on a dead player still in the
                        list (knocked/downed). Optional; if you only
                        know `entity_valid`, leave `entity_dead`
                        OFFSET_UNKNOWN.
- `entity_client_num` — int. Index into `client_info_array`.

---

## 6. Bones (optional — only if you want a skeleton)

IW titles store bone matrices per entity, typically at a fixed offset
inside the entity struct, as an array of 4x4 or 3x4 matrices.

**Approach**:

1. In ReClass, dump a region of 20KB starting at the entity base. Look
   for a run of structured floats that update every frame as the player
   animates — that's the bone array.
2. Identify `bone_stride` (usually 0x40 or 0x30).
3. `bone_pos_in_matrix` is the offset of the world-position triplet
   inside one bone matrix. For a row-major 3x4 bone pose this is
   commonly at +0x30 (the translation column).
4. To find named bone indices (head, neck, etc.), draw a dot at each
   bone index on your teammate's skeleton and see which index lands on
   which joint. Fill the integer fields in `offsets.h`.

Leave bone fields at `OFFSET_UNKNOWN` / `-1` if you skip skeleton; the
rest of the ESP works without them.

---

## 7. Validation self-test

After filling offsets, start the game, launch the ESP, and check:

- Status line shows `ESP: running` (meaning the resolver accepted every
  required offset).
- Your own name is **not** drawn (local client skip works).
- Teammates are **not** drawn when `esp_only_enemies = true`.
- Boxes line up with visible enemies when they're in your FOV.
- When an enemy dies, their box disappears within one snapshot period.

If any of these fail, the offset that's wrong is almost always
`entity_valid`, `entity_dead`, `entity_team`, or (if the decrypt wasn't
transcribed) the entity-array decrypt itself.

---

## 8. What to redo after every patch

Warzone patches almost every week. After a patch:

1. Run the resolver — module size mismatch tells you offsets are stale.
2. Re-dump `refdef` first (most stable, rarely moves).
3. Re-dump entity-array global + re-transcribe decrypt (the keys
   usually rotate, sometimes the whole routine does).
4. Re-dump entity field offsets with ReClass.
5. Update `BuildTag` label and `expected_module_size`.

Every one of these steps is cheap individually. What is not cheap is
realising mid-match that you've been drawing boxes over randomised
memory because you skipped the resolver check.
