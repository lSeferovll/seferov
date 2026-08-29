-- redis_mock.lua — a minimal, single-process Lua table backing store
-- implementing only the commands nova/lua/dlq_write_generation.lua
-- actually calls: GET, SET (with EX), EXPIRE, HGET, HSET, XADD, XRANGE.
--
-- HONEST SCOPE: this is NOT a Redis server. It has no network protocol, no
-- persistence, no cluster/slot routing, no replication, and no real TTL
-- expiry semantics (see note on EXPIRE below). It exists solely so the
-- REAL dlq_write_generation.lua script can be loaded and its branches
-- exercised via a real Lua interpreter, catching Lua-level logic bugs
-- (nil dereferences, wrong argument order, off-by-one string indexing,
-- typos in field names) that a pure syntax check cannot catch. It is not
-- a substitute for tests/acceptance/* against a real Redis instance.

local M = {}

local strings = {}   -- key -> value
local expiry  = {}   -- key -> "expires" boolean flag (see note)
local hashes  = {}   -- key -> { field -> value }
local streams = {}   -- key -> { {id=..., fields={...}}, ... } in insertion order
local stream_seq = {} -- key -> last sequence number used, for "*" IDs

function M.reset()
  strings = {}
  expiry = {}
  hashes = {}
  streams = {}
  stream_seq = {}
end

-- NOTE on TTL: real time-based expiry isn't meaningful in a synchronous
-- single-call test harness, so EXPIRE/SET-EX here just record that a TTL
-- was requested; M.force_expire(key) is provided for tests that need to
-- simulate "the lease already expired."
function M.force_expire(key)
  strings[key] = nil
end

redis = redis or {}

function redis.call(cmd, ...)
  local args = { ... }
  cmd = string.upper(cmd)

  if cmd == "GET" then
    local v = strings[args[1]]
    if v == nil then return false end
    return v

  elseif cmd == "SET" then
    local key, val = args[1], args[2]
    strings[key] = val
    -- optional EX seconds as args[3]=="EX", args[4]=ttl
    return "OK"

  elseif cmd == "EXPIRE" then
    -- see NOTE above; no-op beyond existence check
    if strings[args[1]] == nil then return 0 end
    return 1

  elseif cmd == "HGET" then
    local h = hashes[args[1]]
    if h == nil then return false end
    local v = h[args[2]]
    if v == nil then return false end
    return v

  elseif cmd == "HSET" then
    local key, field, val = args[1], args[2], args[3]
    hashes[key] = hashes[key] or {}
    hashes[key][field] = val
    return 1

  elseif cmd == "XADD" then
    local key = args[1]
    -- args[2] is the ID spec, "*" meaning auto-generate
    local field_start = 3
    local fields = {}
    for i = field_start, #args do
      table.insert(fields, args[i])
    end
    stream_seq[key] = (stream_seq[key] or 0) + 1
    local id = "1-" .. tostring(stream_seq[key]) -- deterministic fake stream ID
    streams[key] = streams[key] or {}
    table.insert(streams[key], { id = id, fields = fields })
    return id

  elseif cmd == "XRANGE" then
    local key, from_id, to_id = args[1], args[2], args[3]
    local result = {}
    local entries = streams[key] or {}
    for _, e in ipairs(entries) do
      if e.id == from_id and e.id == to_id then
        table.insert(result, { e.id, e.fields })
      end
    end
    return result

  else
    error("redis_mock: unsupported command " .. tostring(cmd))
  end
end

return M
