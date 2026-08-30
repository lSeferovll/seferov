--[[
dlq_write_generation.lua — mirrors dlq/dlq_model.py exactly (same branches,
same status codes, same ordering of checks). That model was executed and
tested here (dlq/test_dlq_model.py, 15/15 passing); THIS FILE WAS NOT — no
Redis was available in the environment that wrote it. Before trusting this
script:

  1. Load it into a real Redis instance and run it against the SAME 15
     scenarios in test_dlq_model.py, translated to real EVALSHA calls
     (tests/acceptance/test_generation_fence.py etc. in the repository
     layout the architecture doc specifies).
  2. Specifically re-verify the KEYS/hash-tag colocation
     ({nova:<shard>}:dlq:stream / :dlq:dedup:<event_id> / :dlq:index) under
     a real 6-node cluster — that property cannot be checked outside a
     real cluster no matter how careful the Lua is.

KEYS[1] = dedup key      ({nova:X}:dlq:dedup:<event_id>)
KEYS[2] = index key      ({nova:X}:dlq:index)         -- a Redis HASH
KEYS[3] = stream key     ({nova:X}:dlq:stream)         -- a Redis STREAM

ARGV[1] = action: "CLAIM" | "RENEW" | "COMMIT_CREATE" | "BIND_EXISTING"
ARGV[2] = event_id
ARGV[3] = generation token (CLAIM/RENEW/COMMIT_CREATE) or discovered_entry_id (BIND_EXISTING)
ARGV[4] = ttl_seconds (CLAIM/RENEW) or entry_id to create (COMMIT_CREATE, unused otherwise)

Status codes (must match dlq_model.py exactly):
  1  CREATED / CLAIMED / RENEWED
  2  EXISTING / BOUND
  3  ALREADY_CREATING
 -1  INDEX_CONFLICT
 -2  INDEX_STALE
 -4  INVALID_TTL
 -5  GENERATION_EXPIRED_OR_FENCED
 -6  INVALID_DISCOVERY_ID
 -7  INVALID_STATE_CORRUPTION
 -8  INVALID_GENERATION_TOKEN
--]]

local dedup_key  = KEYS[1]
local index_key  = KEYS[2]
local stream_key = KEYS[3]

local action = ARGV[1]
local event_id = ARGV[2]

local function is_creating(state)
  return state and string.sub(state, 1, 9) == "CREATING:"
end

local function is_dlq(state)
  return state and string.sub(state, 1, 4) == "DLQ:"
end

local function creating_token(state)
  return string.sub(state, 10)
end

if action == "CLAIM" then
  local generation = ARGV[3]
  local ttl_seconds = tonumber(ARGV[4])
  if not ttl_seconds or ttl_seconds <= 0 then
    return -4 -- INVALID_TTL
  end

  local state = redis.call("GET", dedup_key)

  if state == "CORRUPTED" then
    return -7 -- INVALID_STATE_CORRUPTION
  end

  if state == false then
    redis.call("SET", dedup_key, "CREATING:" .. generation, "EX", ttl_seconds)
    return 1 -- CREATED
  end

  if is_creating(state) then
    return 3 -- ALREADY_CREATING (covers both "someone else owns it" and a
             -- retried request for the same generation; the caller
             -- distinguishes those by comparing the token it holds)
  end

  if is_dlq(state) then
    return 2 -- EXISTING_BOUND
  end

  return -7 -- INVALID_STATE_CORRUPTION (unrecognized state shape)

elseif action == "RENEW" then
  local generation = ARGV[3]
  local ttl_seconds = tonumber(ARGV[4])
  if not ttl_seconds or ttl_seconds <= 0 then
    return -4 -- INVALID_TTL
  end

  local state = redis.call("GET", dedup_key)
  if state == ("CREATING:" .. generation) then
    redis.call("EXPIRE", dedup_key, ttl_seconds)
    return 1 -- RENEWED
  end

  -- Expired (state is false), fenced by a newer generation, or already
  -- committed to DLQ:<id> — all reject a stale renew (I-18).
  return -5 -- GENERATION_EXPIRED_OR_FENCED

elseif action == "COMMIT_CREATE" then
  local generation = ARGV[3]
  local entry_id_hint = ARGV[4] -- caller's proposed entry id; see NOTE below

  local state = redis.call("GET", dedup_key)
  if state ~= ("CREATING:" .. generation) then
    -- I-17: no XADD without exact generation ownership.
    return -5 -- GENERATION_EXPIRED_OR_FENCED
  end

  local existing_index = redis.call("HGET", index_key, event_id)

  --[[
  NOTE on entry IDs: Redis Stream entry IDs are assigned by XADD itself
  (typically via the "*" auto-ID form), not chosen by the caller ahead of
  time. This differs from dlq_model.py, where the Python caller picks
  entry_id up front for simplicity. The production-correct sequence here
  is:
    1. XADD stream_key * event_id <event_id> ...payload fields...
    2. take the entry ID XADD returns
    3. THEN check/set the index against that real ID, still inside this
       same Lua script (atomic, no separate round trip)
  which is what the block below does — entry_id_hint is intentionally
  unused for ID assignment; it exists only so a caller can pass through
  additional payload if desired. Flagging this explicitly because copying
  dlq_model.py's "entry_id chosen by the caller" convention verbatim into
  the real Lua would be a mismatch with how Redis Streams actually work,
  and I'd rather document that mismatch than silently paper over it.
  --]]

  local new_entry_id = redis.call("XADD", stream_key, "*", "event_id", event_id)

  if existing_index ~= false and existing_index ~= new_entry_id then
    -- Extremely unlikely (would require an index already pointing
    -- somewhere while we still held an uncommitted CREATING lease for the
    -- same event_id) but fail closed rather than silently overwrite.
    return -1 -- INDEX_CONFLICT
  end

  redis.call("HSET", index_key, event_id, new_entry_id)
  redis.call("SET", dedup_key, "DLQ:" .. new_entry_id)

  return 1 -- CREATED

elseif action == "BIND_EXISTING" then
  local discovered_entry_id = ARGV[3]

  local existing_index = redis.call("HGET", index_key, event_id)
  if existing_index ~= false and existing_index ~= discovered_entry_id then
    return -1 -- INDEX_CONFLICT
  end

  local entries = redis.call("XRANGE", stream_key, discovered_entry_id, discovered_entry_id)
  if #entries == 0 then
    return -2 -- INDEX_STALE: index/discovery pointed at a missing stream entry
  end

  -- entries[1] = { id, { field1, value1, field2, value2, ... } }
  local fields = entries[1][2]
  local found_event_id = nil
  for i = 1, #fields, 2 do
    if fields[i] == "event_id" then
      found_event_id = fields[i + 1]
      break
    end
  end

  if found_event_id ~= event_id then
    return -6 -- INVALID_DISCOVERY_ID
  end

  redis.call("HSET", index_key, event_id, discovered_entry_id)
  redis.call("SET", dedup_key, "DLQ:" .. discovered_entry_id)

  return 2 -- EXISTING_BOUND

else
  return -8 -- INVALID_GENERATION_TOKEN (repurposed here as "invalid action")
end
