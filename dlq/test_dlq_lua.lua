-- test_dlq_lua.lua — ACTUALLY LOADS AND CALLS the real
-- nova/lua/dlq_write_generation.lua script (via loadfile + a function
-- wrapper, since the script body uses KEYS/ARGV globals the way Redis
-- injects them) against redis_mock.lua, mirroring the scenarios in
-- dlq/test_dlq_model.py. This is real execution of the real script, not a
-- reimplementation — it is the strongest verification available without
-- an actual Redis server.

package.path = package.path .. ";./?.lua"
local mock = require("redis_mock")

local script_path = "../nova/lua/dlq_write_generation.lua"

local function run_script(keys, argv)
  KEYS = keys
  ARGV = argv
  local chunk, load_err = loadfile(script_path)
  if not chunk then
    error("failed to load script: " .. tostring(load_err))
  end
  return chunk()
end

local failures = {}
local total = 0

local function check(name, condition)
  total = total + 1
  if condition then
    print("PASS: " .. name)
  else
    print("FAIL: " .. name)
    table.insert(failures, name)
  end
end

local DEDUP = "{nova:X}:dlq:dedup:evt"
local INDEX = "{nova:X}:dlq:index"
local STREAM = "{nova:X}:dlq:stream"

-- ---- CLAIM / I-16 ---------------------------------------------------------
mock.reset()
do
  local r1 = run_script({ DEDUP, INDEX, STREAM }, { "CLAIM", "evt-1", "g1", "30" })
  local r2 = run_script({ DEDUP, INDEX, STREAM }, { "CLAIM", "evt-1", "g2", "30" })
  check("Lua: first CLAIM returns 1 (CREATED)", r1 == 1)
  check("Lua: second CLAIM returns 3 (ALREADY_CREATING)", r2 == 3)
end

-- ---- COMMIT_CREATE fencing / I-17 -----------------------------------------
mock.reset()
do
  local r_unfenced = run_script({ DEDUP, INDEX, STREAM }, { "COMMIT_CREATE", "evt-2", "g1" })
  check("Lua: unfenced COMMIT_CREATE returns -5 (GENERATION_EXPIRED_OR_FENCED)", r_unfenced == -5)

  run_script({ DEDUP, INDEX, STREAM }, { "CLAIM", "evt-3", "g1", "30" })
  local r_wrong_token = run_script({ DEDUP, INDEX, STREAM }, { "COMMIT_CREATE", "evt-3", "wrong-gen" })
  check("Lua: wrong-generation COMMIT_CREATE returns -5", r_wrong_token == -5)

  local r_ok = run_script({ DEDUP, INDEX, STREAM }, { "COMMIT_CREATE", "evt-3", "g1" })
  check("Lua: correctly-fenced COMMIT_CREATE returns 1 (CREATED)", r_ok == 1)

  check("Lua: COMMIT_CREATE actually wrote a stream entry via real XADD",
        run_script({ DEDUP, INDEX, STREAM }, { "BIND_EXISTING", "evt-3", "1-1" }) == 2)
end

-- ---- RENEW fencing / I-18 --------------------------------------------------
mock.reset()
do
  local dedup4 = "{nova:X}:dlq:dedup:evt-4"
  run_script({ dedup4, INDEX, STREAM }, { "CLAIM", "evt-4", "g1", "30" })
  local r_renew_ok = run_script({ dedup4, INDEX, STREAM }, { "RENEW", "evt-4", "g1", "30" })
  check("Lua: current-generation RENEW returns 1", r_renew_ok == 1)

  local dedup5 = "{nova:X}:dlq:dedup:evt-5"
  run_script({ dedup5, INDEX, STREAM }, { "CLAIM", "evt-5", "g1", "30" })
  mock.force_expire(dedup5) -- simulate lease expiry
  run_script({ dedup5, INDEX, STREAM }, { "CLAIM", "evt-5", "g2", "30" }) -- new owner takes over
  local r_stale_renew = run_script({ dedup5, INDEX, STREAM }, { "RENEW", "evt-5", "g1", "30" })
  check("Lua: stale-generation RENEW returns -5 after another generation claimed", r_stale_renew == -5)
end

-- ---- BIND_EXISTING / index integrity ---------------------------------------
mock.reset()
do
  local r_stale_index = run_script({ "{nova:X}:dlq:dedup:evt-6", INDEX, STREAM },
                                    { "BIND_EXISTING", "evt-6", "9-9" }) -- entry never XADD'ed
  check("Lua: BIND_EXISTING against a nonexistent stream entry returns -2 (INDEX_STALE)",
        r_stale_index == -2)
end

mock.reset()
do
  run_script({ "{nova:X}:dlq:dedup:evt-7", INDEX, STREAM }, { "CLAIM", "evt-7", "g1", "30" })
  run_script({ "{nova:X}:dlq:dedup:evt-7", INDEX, STREAM }, { "COMMIT_CREATE", "evt-7", "g1" })
  -- evt-7 is now bound to entry "1-1". A different discovered id must conflict.
  local r_conflict = run_script({ "{nova:X}:dlq:dedup:evt-7", INDEX, STREAM },
                                 { "BIND_EXISTING", "evt-7", "1-2" })
  check("Lua: BIND_EXISTING conflicting index returns -1 (INDEX_CONFLICT)", r_conflict == -1)
end

print()
if #failures > 0 then
  print(#failures .. " FAILED out of " .. total .. ": " .. table.concat(failures, ", "))
  os.exit(1)
else
  print("All " .. total .. " Lua-level checks PASSED against the REAL dlq_write_generation.lua "
    .. "script, running under a mock Redis (see redis_mock.lua for scope/limits).")
end
