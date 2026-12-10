local BRPlayerCharacterBase = {
  ServerRPC = {},
  ClientRPC = {},
  MulticastRPC = {}
}

BRPlayerCharacterBase.ServerRPC.ServerRPC_NearDeathGiveupRescue = { Reliable = true, Params = {} }
BRPlayerCharacterBase.ServerRPC.ServerRPC_CarryDeadBox = { Reliable = true, Params = { UEnums.EPropertyClass.Object } }
BRPlayerCharacterBase.ServerRPC.RPC_Server_GmPlayAction = { Reliable = true, Params = { UEnums.EPropertyClass.Int } }
BRPlayerCharacterBase.MulticastRPC.MulticastRPC_GmPlayAction = { Reliable = true, Params = { UEnums.EPropertyClass.Int } }
BRPlayerCharacterBase.ClientRPC.RPC_Client_SetShouldCheckPassWall = { Reliable = true, Params = { UEnums.EPropertyClass.Bool } }
BRPlayerCharacterBase.ClientRPC.ClientRPC_TriggerHighlightMoment = { Reliable = true, Params = { UEnums.EPropertyClass.UInt32, UEnums.EPropertyClass.UInt32 } }

local ENetRole = import("ENetRole")
local EPawnState = import("EPawnState")
local ESpecialMovementType = import("ESpecialMovementType")
local ESpiderSwingMoveState = import("ESpiderSwingMoveState")
local ESurviveWeaponPropSlot = import("ESurviveWeaponPropSlot")
local EParachuteState = import("EParachuteState")
local EMovementMode = import("EMovementMode")
local EStateType = import("EStateType")
local ESTEPoseState = import("ESTEPoseState")
local EGameModeType = import("EGameModeType")
local STExtraGameStateBase = import("STExtraGameStateBase")
local UKismetSystemLibrary = import("KismetSystemLibrary")
local USTExtraBlueprintFunctionLibrary = import("STExtraBlueprintFunctionLibrary")
local GameplayData = require("GameLua.GameCore.Data.GameplayData")
local GamePlayTools = require("GameLua.Mod.BaseMod.Common.GamePlayTools")
local MatchModeIds = require("GameLua.Mod.BaseMod.GamePlay.Config.MatchModeIdsConfig")

do
-- AUTH GATE: BRPlayer-compatible online login
-- ============================================================================
-- 1. LICENSE CONFIG + CORE
-- ============================================================================
local MasterLicenseConfig = (function()
    return {
        url = 'https://grwauth.lat/connect', game = 'PUBGM',
        timeout = 10, clockSkew = 120, expiryPath = nil,
        manualExpiry = "2026-12-31 23:59:59", tamperTolerance = 5,
        secret = 'DIAMONDYT',
    }
end)()

local MasterLicenseCore = (function()
    local Primitives = (function()
        local floor, abs, max = math.floor, math.abs, math.max
        local byte, char, format = string.byte, string.char, string.format
        local U32 = 4294967296
        local AND, XOR = {}, {}
        for a = 0, 15 do for b = 0, 15 do
            local av, bv, both, different, place = a, b, 0, 0, 1
            for _ = 1, 4 do
                local x, y = av % 2, bv % 2
                if x == 1 and y == 1 then both = both + place end
                if x ~= y then different = different + place end
                av, bv, place = floor(av / 2), floor(bv / 2), place * 2
            end
            AND[a * 16 + b], XOR[a * 16 + b] = both, different
        end end
        local function bitop(a, b, lookup)
            local value, place = 0, 1
            for _ = 1, 8 do
                value = value + lookup[(a % 16) * 16 + b % 16] * place
                a, b, place = floor(a / 16), floor(b / 16), place * 16
            end
            return value
        end
        local function band(a, b) return bitop(a, b, AND) end
        local function bxor(a, b) return bitop(a, b, XOR) end
        local function rol(value, amount)
            local divisor = 2 ^ (32 - amount)
            return (value % divisor) * 2 ^ amount + floor(value / divisor)
        end
        local function little32(value)
            return char(value % 256, floor(value / 256) % 256,
                floor(value / 65536) % 256, floor(value / 16777216) % 256)
        end
        local K = {
            0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
            0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
            0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
            0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
            0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
            0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
            0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
            0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
        }
        local SHIFT = {7,12,17,22,5,9,14,20,4,11,16,23,6,10,15,21}
        local function md5_raw(input)
            assert(type(input) == "string", "MD5 input must be a string")
            local size = #input
            local message = input .. char(128) .. string.rep(char(0), (55 - size) % 64)
                .. little32((size * 8) % U32) .. little32(floor(size / 536870912))
            local h0, h1, h2, h3 = 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476
            local words = {}
            for offset = 1, #message, 64 do
                for j = 0, 15 do
                    local a, b, c, d = byte(message, offset + j * 4, offset + j * 4 + 3)
                    words[j] = a + b * 256 + c * 65536 + d * 16777216
                end
                local a, b, c, d = h0, h1, h2, h3
                for i = 0, 63 do
                    local f, g, shiftBase
                    if i < 16 then
                        f, g, shiftBase = band(b, c) + band(U32 - 1 - b, d), i, 0
                    elseif i < 32 then
                        f, g, shiftBase = band(d, b) + band(U32 - 1 - d, c), (5 * i + 1) % 16, 4
                    elseif i < 48 then
                        f, g, shiftBase = bxor(bxor(b, c), d), (3 * i + 5) % 16, 8
                    else
                        local bOrNotD = U32 - 1 - band(U32 - 1 - b, d)
                        f, g, shiftBase = bxor(c, bOrNotD), (7 * i) % 16, 12
                    end
                    local nextB = (b + rol((a + f + K[i + 1] + words[g]) % U32,
                        SHIFT[shiftBase + i % 4 + 1])) % U32
                    a, b, c, d = d, nextB, b, c
                end
                h0, h1, h2, h3 = (h0 + a) % U32, (h1 + b) % U32, (h2 + c) % U32, (h3 + d) % U32
            end
            return little32(h0) .. little32(h1) .. little32(h2) .. little32(h3)
        end
        local function hex(input)
            return (input:gsub(".", function(c) return format("%02x", byte(c)) end))
        end
        local function md5(input) return hex(md5_raw(input)) end
        local function form_encode(input)
            assert(type(input) == "string", "Form value must be a string")
            return (input:gsub("[^A-Za-z0-9%-%._~ ]", function(c)
                return format("%%%02X", byte(c)) end):gsub(" ", "+"))
        end
        local function constant_time_equal(a, b)
            if type(a) ~= "string" or type(b) ~= "string" then return false end
            local difference = abs(#a - #b)
            for i = 1, max(#a, #b) do
                difference = difference + abs((byte(a, i) or 0) - (byte(b, i) or 0))
            end
            return difference == 0
        end
        local function name_uuid(input)
            local digest = md5_raw(input)
            local h = hex(digest:sub(1,6) .. char(byte(digest,7) % 16 + 48)
                .. digest:sub(8,8) .. char(byte(digest,9) % 64 + 128) .. digest:sub(10))
            return h:sub(1,8) .. "-" .. h:sub(9,12) .. "-" .. h:sub(13,16)
                .. "-" .. h:sub(17,20) .. "-" .. h:sub(21,32)
        end
        return {md5 = md5, md5_raw = md5_raw, form_encode = form_encode,
                constant_time_equal = constant_time_equal, name_uuid = name_uuid}
    end)()

    local SESSION_KEY = '__MasterLicenseSession_v1'
    local SAVED_KEY_FILE = 'UX_Official_license_key.txt'

    local function getSavedKeyPaths()
        return {
            '/Documents/UXOfficialTrackerExtra/Saved/Paks/' .. SAVED_KEY_FILE,
            '/Documents/UXOfficialTrackerExtra/Saved/Paks/puffer_temp/' .. SAVED_KEY_FILE,
            'UXOfficialTrackerExtra/Saved/Paks/' .. SAVED_KEY_FILE,
            '../../UXOfficialTrackerExtra/Saved/Paks/' .. SAVED_KEY_FILE,
            '//storage/emulated/0/Android/data/com.tencent.ig/files/UE4Game/UXOfficialTrackerExtra/UXOfficialTrackerExtra/Saved/Paks/' .. SAVED_KEY_FILE,
            '//storage/emulated/0/Android/data/com.pubg.imobile/files/UE4Game/UXOfficialTrackerExtra/UXOfficialTrackerExtra/Saved/Paks/' .. SAVED_KEY_FILE,
        }
    end

    local function loadSavedKey()
        for _, path in ipairs(getSavedKeyPaths()) do
            local f = io.open(path, 'r')
            if f then
                local key = f:read('*a')
                f:close()
                if type(key) == 'string' then
                    key = key:match('^%s*(.-)%s*$')
                    if #key > 0 and #key <= 512 then return key end
                end
            end
        end
        return nil
    end

    local function saveSavedKey(key)
        if type(key) ~= 'string' then return false end
        key = key:match('^%s*(.-)%s*$')
        if #key == 0 or #key > 512 then return false end
        local wroteAny = false
        for _, path in ipairs(getSavedKeyPaths()) do
            local f = io.open(path, 'w')
            if f then
                f:write(key)
                f:close()
                wroteAny = true
            end
        end
        return wroteAny
    end

    local function clearSavedKey()
        for _, path in ipairs(getSavedKeyPaths()) do
            pcall(function()
                local f = io.open(path, 'w')
                if f then f:write(''); f:close() end
            end)
        end
    end

    local function loadSession()
        local g = rawget(_G, SESSION_KEY)
        if type(g) ~= 'table' or g.authorized ~= true then return nil end
        if type(g.expiresAt) == 'number' and g.expiresAt <= os.time() then
            _G[SESSION_KEY] = nil; return nil
        end
        return g
    end
    local function saveSession(expiresAt)
        pcall(function()
            _G[SESSION_KEY] = {authorized = true, expiresAt = expiresAt, issuedAt = os.time()}
        end)
    end
    local function clearSession() pcall(function() _G[SESSION_KEY] = nil end) end

    local CreateLocalExpiry = (function()
        return function(cfg, wallReader)
            local E = {}
            local expiredText = 'Mod expired. DM +92 [ 03121808681 ] for renewal.'
            local tamperText  = "Don't be over smart"
            local blockedMessage, blockedPhase
            local function finite(n)
                return type(n) == 'number' and n == n and n ~= math.huge and n ~= -math.huge
            end
            local function parse(text)
                if type(text) ~= 'string' then return nil end
                local y,m,d,h,n,s = text:match('^(%d%d%d%d)%-(%d%d)%-(%d%d) (%d%d):(%d%d):(%d%d)$')
                y,m,d,h,n,s = tonumber(y),tonumber(m),tonumber(d),tonumber(h),tonumber(n),tonumber(s)
                if not y or y < 1970 or y > 9999 or m < 1 or m > 12 or h > 23 or n > 59 or s > 59 then return nil end
                local leap = y % 4 == 0 and (y % 100 ~= 0 or y % 400 == 0)
                local months = {31, leap and 29 or 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
                if d < 1 or d > months[m] then return nil end
                local prior = y - 1
                local days = 365 * (y - 1970) + math.floor(prior / 4) - math.floor(1969 / 4)
                    - math.floor(prior / 100) + math.floor(1969 / 100)
                    + math.floor(prior / 400) - math.floor(1969 / 400)
                for i = 1, m - 1 do days = days + months[i] end
                return (days + d - 1) * 86400 + h * 3600 + n * 60 + s - 6 * 3600
            end
            local configured = type(cfg.manualExpiry) == 'string'
                and cfg.manualExpiry:match('^%s*(.-)%s*$') or cfg.manualExpiry
            local expiry = parse(configured)
            local skew = cfg.clockSkew or 120
            if configured ~= nil and configured ~= '' and not expiry then
                blockedMessage, blockedPhase = 'Invalid local expiry date. Use YYYY-MM-DD HH:MM:SS.', 'error'
            end
            local function block(message, phase)
                if not blockedMessage then blockedMessage, blockedPhase = message, phase end
                return false, blockedMessage, blockedPhase
            end
            function E.Status() return not blockedMessage, blockedMessage, blockedPhase end
            function E.MarkTampered() return block(tamperText, 'tampered') end
            function E.GetExpiry() return expiry end
            function E.Accept(server, now, world, phone, rtt)
                if blockedMessage then return E.Status() end
                if not finite(server) or not finite(now) or now < 0 or world == nil
                    or not finite(rtt) or rtt < 0 or not finite(phone) then
                    return block('Clock verification unavailable.', 'error')
                end
                if math.abs(phone - server) > skew + rtt then return E.MarkTampered() end
                if expiry and server + rtt >= expiry then return block(expiredText, 'expired') end
                return true
            end
            return E
        end
    end)()

    local CreateAuth = (function()
        return function(P, cfg, deps)
            local A = {}
            local phase, message = 'locked', 'Enter your key to sign in.'
            local allowed, pending, generation = false, nil, 0
            local expiresAt
            local lastRequestLatencyMs, lastResponseTime, lastResponseWorld
            local startFn, stopFn, payloadStarted, restartRequired
            local localExpiry = deps.localExpiry
            local savedKey = loadSavedKey()
            do
                local stored = loadSession()
                if stored then
                    allowed = true; expiresAt = stored.expiresAt
                    phase, message = 'active', 'Session restored'
                end
            end
            if localExpiry then
                local ok, text, state = localExpiry.Status()
                if not ok then message, phase = text, state end
            end
            local function finite(n)
                return type(n) == 'number' and n == n and n ~= math.huge and n ~= -math.huge
            end
            local function readClock()
                local ok, n, w = pcall(deps.clock)
                if ok and finite(n) and n >= 0 and w ~= nil then return n, w end
            end
            local function notify(text, state)
                message, phase = text, state
                if type(deps.status) == 'function' then pcall(deps.status, text, state) end
            end
            local function stopPayload()
                if payloadStarted then
                    payloadStarted = false
                    local ok, accepted = pcall(stopFn)
                    if not ok or accepted == false then restartRequired = true end
                end
            end
            local function revoke(text, state)
                generation = generation + 1
                allowed, pending, expiresAt = false, nil, nil
                lastRequestLatencyMs, lastResponseTime, lastResponseWorld = nil, nil, nil
                stopPayload()
                local localDenied = false
                if localExpiry then
                    local ok, localText, localPhase = localExpiry.Status()
                    if not ok then text, state, localDenied = localText, localPhase, true end
                end
                notify(restartRequired and not localDenied
                    and 'Restart required: payload cleanup failed.' or text, state or 'error')
            end
            local function startPayload()
                if payloadStarted or not startFn then return true end
                payloadStarted = true
                local before = generation
                local ok, accepted = pcall(startFn)
                if not ok or accepted == false then
                    restartRequired = true
                    revoke('Restart required: offline script startup failed.', 'error')
                    return false
                end
                return generation == before and allowed
            end
            local function denyReason(reason)
                if type(reason) ~= 'string' then return 'Expired' end
                local lower = reason:sub(1, 120):lower():gsub('[_%s%-]+', ' ')
                if lower == 'max devices' or lower == 'maximum devices'
                    or lower == 'max devices reached' then
                    return 'Max Devices'
                end
                local clean = reason
                for _, field in ipairs({'key', 'serial'}) do
                    if pending and type(pending[field]) == 'string' and #pending[field] > 0 then
                        local needle = pending[field]:gsub('([^%w])', '%%%1')
                        clean = clean:gsub(needle, '[' .. field .. ']')
                    end
                end
                if type(cfg.secret) == 'string' and #cfg.secret > 0 then
                    clean = clean:gsub(cfg.secret:gsub('([^%w])', '%%%1'), '[credential]')
                end
                clean = clean:gsub('[%c]', ' '):sub(1, 120)
                return clean == '' and 'Expired' or ('Expired: ' .. clean)
            end
            local function configuredExpiry(result)
                if cfg.expiryPath == nil then return nil, true end
                if type(cfg.expiryPath) ~= 'table' or #cfg.expiryPath == 0 then return nil, false end
                local v = result
                for _, name in ipairs(cfg.expiryPath) do
                    if type(v) ~= 'table' then return nil, false end
                    v = rawget(v, name)
                end
                return v, finite(v) and v > 0 and v % 1 == 0
            end
            local function begin(key)
                if restartRequired or pending then return false end
                if localExpiry then
                    local ok, text, state = localExpiry.Status()
                    if not ok then revoke(text, state); return false end
                end
                if type(key) ~= 'string' then key = '' end
                key = key:match('^%s*(.-)%s*$')
                if #key == 0 or #key > 512 then
                    revoke('Expired: enter a valid key.', 'denied'); return false
                end
                local now, world = readClock()
                if not now then
                    revoke('Game clock unavailable. Try again in a match.', 'error'); return false
                end
                local okSerial, serial = pcall(deps.serial, key)
                if not okSerial or type(serial) ~= 'string' or #serial == 0 or #serial > 512 then
                    revoke('Device identifier unavailable.', 'error'); return false
                end
                generation = generation + 1
                local requestId = generation
                pending = {id = requestId, key = key, serial = serial,
                           started = now, world = world, deadline = now + cfg.timeout}
                notify('Signing in...', 'pending')
                if not pending or pending.id ~= requestId or generation ~= requestId then return false end
                local body = 'game=' .. P.form_encode(cfg.game)
                    .. '&user_key=' .. P.form_encode(key)
                    .. '&serial=' .. P.form_encode(serial)
                local function received(success, raw)
                    if not pending or pending.id ~= requestId or generation ~= requestId then return end
                    local current, worldNow = readClock()
                    if not current or worldNow ~= pending.world or current < pending.started
                        or current >= pending.deadline then
                        revoke('Request expired. Please sign in again.', 'error'); return
                    end
                    if success ~= true or type(raw) ~= 'string' or #raw == 0 or #raw > 32768 then
                        revoke('Connection failed. Please try again.', 'error'); return
                    end
                    local ok, result = pcall(deps.decode, raw)
                    if not ok or type(result) ~= 'table' then
                        revoke('Invalid server response.', 'error'); return
                    end
                    if result.status ~= true then revoke(denyReason(result.reason), 'denied'); return end
                    local data = result.data
                    if type(data) ~= 'table' or type(data.token) ~= 'string' or #data.token ~= 32
                        or not data.token:match('^[%x]+$') or not finite(data.rng) or data.rng % 1 ~= 0 then
                        revoke('Incomplete server response.', 'error'); return
                    end
                    local expected = P.md5(cfg.game .. '-' .. key .. '-' .. serial .. '-' .. cfg.secret)
                    if not P.constant_time_equal(data.token:lower(), expected) then
                        revoke('Server token verification failed.', 'denied'); return
                    end
                    local okWall, wall = pcall(deps.wall)
                    if not okWall or not finite(wall) then
                        revoke('Phone clock unavailable.', 'error'); return
                    end
                    if localExpiry then
                        local accepted, text, state = localExpiry.Accept(
                            data.rng, current, worldNow, wall, current - pending.started)
                        if not accepted then revoke(text, state); return end
                    elseif math.abs(wall - data.rng) > cfg.clockSkew then
                        revoke('Phone/server clock mismatch. Check automatic time.', 'error'); return
                    end
                    local expiry, validExpiry = configuredExpiry(result)
                    if not validExpiry then
                        revoke('Configured server expiry field is missing or invalid.', 'error'); return
                    end
                    if expiry and expiry - data.rng - (current - pending.started) <= 0 then
                        revoke('Expired', 'denied'); return
                    end
                    local fixedExpiry = localExpiry and localExpiry.GetExpiry()
                    if fixedExpiry then expiry = math.min(expiry or fixedExpiry, fixedExpiry) end
                    lastRequestLatencyMs = (current - pending.started) * 1000
                    lastResponseTime, lastResponseWorld = current, worldNow
                    pending = nil
                    allowed, expiresAt = true, expiry
                    saveSession(expiresAt)
                    -- Remember the successfully authenticated key so the next
                    -- game launch can restore access without asking again.
                    pcall(function()
                        saveSavedKey(key)
                        savedKey = key
                        _G.__UX_SAVED_LICENSE_KEY = key
                        if type(_G.__UXPersistLicenseKey) == 'function' then
                            _G.__UXPersistLicenseKey(key)
                        end
                        if type(_G.SHMenuSave) == 'function' then
                            _G.SHMenuSave()
                        end
                    end)
                    if not startPayload() then return end
                    notify('Login successful.', 'active')
                end
                local ok, accepted = pcall(deps.post, cfg.url,
                    {['Content-Type'] = 'application/x-www-form-urlencoded'},
                    body, received, cfg.timeout)
                if not ok or accepted == false then
                    revoke('HTTP request could not start.', 'error'); return false
                end
                return true
            end
            function A.Login(key) if allowed then return false end; return begin(key) end
            function A.Tick()
                if not pending then return end
                local now, world = readClock()
                if not now or world ~= pending.world or now < pending.started then
                    revoke('Login interrupted by map loading. Please try again when ready.', 'locked'); return
                end
                if now >= pending.deadline then
                    revoke('Request timed out. Please try again.', 'error')
                end
            end
            function A.IsAuthorized()
                if allowed and not restartRequired then return true end
                local stored = loadSession()
                if stored and not restartRequired then
                    allowed = true; expiresAt = stored.expiresAt; return true
                end
                return false
            end
            function A.Logout() clearSession(); revoke('Expired: signed out.', 'locked') end
            function A.FailClosed(text, requiresRestart)
                if requiresRestart == true then restartRequired = true end
                revoke(text or 'Online access unavailable.', 'error')
            end
            function A.ReportClockTampering()
                if localExpiry then localExpiry.MarkTampered() end
                revoke("Don't be over smart", 'tampered')
            end
            function A.Bind(onStart, onStop)
                if type(onStart) ~= 'function' or type(onStop) ~= 'function' then
                    return false, 'START_AND_STOP_REQUIRED'
                end
                if startFn and (startFn ~= onStart or stopFn ~= onStop) then
                    return false, 'ALREADY_BOUND'
                end
                startFn, stopFn = onStart, onStop
                if A.IsAuthorized() then return startPayload() end
                return true
            end
            function A.Unbind()
                revoke('Offline script disconnected.', 'locked')
                startFn, stopFn = nil, nil
            end
            function A.GetSavedKey()
                if type(savedKey) == 'string' and #savedKey > 0 then return savedKey end
                local g = rawget(_G, '__UX_SAVED_LICENSE_KEY')
                if type(g) == 'string' and #g > 0 then return g end
                return nil
            end
            function A.SetSavedKey(key)
                if type(key) ~= 'string' then return false end
                key = key:match('^%s*(.-)%s*$')
                if #key == 0 or #key > 512 then return false end
                savedKey = key
                pcall(function()
                    _G.__UX_SAVED_LICENSE_KEY = key
                    saveSavedKey(key)
                    if type(_G.__UXPersistLicenseKey) == 'function' then _G.__UXPersistLicenseKey(key) end
                end)
                return true
            end
            function A.GetRemainingSeconds() return nil end
            function A.GetState()
                local authorized = A.IsAuthorized()
                local sample, age
                if authorized and lastRequestLatencyMs ~= nil then
                    local now, world = readClock()
                    if now and world == lastResponseWorld and now >= lastResponseTime then
                        sample, age = lastRequestLatencyMs, now - lastResponseTime
                    end
                end
                return {
                    phase = phase, message = message, authorized = authorized,
                    sessionAuthorized = authorized, expiresAt = expiresAt,
                    accessPolicy = "game_session", expiryCheckPolicy = "login_only",
                    periodicRecheck = false, pending = pending ~= nil,
                    linked = startFn ~= nil, restartRequired = restartRequired == true,
                    lastRequestLatencyMs = sample, lastRequestLatencyAgeSeconds = age,
                    latencyScope = "license_http_round_trip"
                }
            end
            return A
        end
    end)()

    local Core = {Primitives = Primitives, createExpiry = CreateLocalExpiry}
    function Core.new(config, dependencies)
        assert(type(config) == 'table' and type(dependencies) == 'table',
            'License configuration and dependencies required')
        local deps = {}
        for key, value in pairs(dependencies) do deps[key] = value end
        if deps.localExpiry == nil then deps.localExpiry = CreateLocalExpiry(config, deps.wall) end
        return CreateAuth(Primitives, config, deps)
    end
    return Core
end)()

-- ============================================================================
-- 2. LOGIN UI
-- ============================================================================
local MasterLoginUI = (function()
    local Module = {}
    function Module.new(env)
        env = env or _G
        local require = env.require or require
        local function global(name)
            local ok, value = pcall(function() return env[name] end)
            if ok then return value end
        end
        local UI = {_status = "Enter your key", _busy = false, _data = nil}
        local function member(object, name)
            if object == nil then return nil end
            local ok, value = pcall(function() return object[name] end)
            if ok then return value end
        end
        local function valid(object)
            local check = member(global("slua"), "isValid")
            if object == nil then return false end
            if type(check) == 'function' then
                local ok, result = pcall(check, object)
                if ok and result == true then return true end
            end
            local game = global('Game')
            local fallback = member(game, 'IsValid')
            if type(fallback) == 'function' then
                local ok, result = pcall(fallback, game, object)
                return ok and result == true
            end
            return false
        end
        local function imported(name)
            local loader = global("import")
            if type(loader) ~= "function" then return nil end
            local ok, result = pcall(loader, name)
            if ok then return result end
        end
        local function construct(class, ...)
            if class == nil then return nil end
            local ok, result = pcall(class, ...)
            if ok then return result end
        end
        local function vector(x, y)
            return construct(global("FVector2D") or imported("Vector2D"), x, y)
                or {X = x, Y = y}
        end
        local function color(r, g, b, a)
            return construct(global("FLinearColor") or imported("LinearColor"), r, g, b, a)
                or {R = r, G = g, B = b, A = a}
        end
        local function visibility(widget, value)
            local setter = member(widget, "SetWidgetVisibility") or member(widget, "SetVisibility")
            assert(type(setter) == "function", "UI_VISIBILITY_UNAVAILABLE")
            setter(widget, value)
        end
        local function setTextStyle(widget, size, textColor)
            pcall(function()
                local font = widget.Font
                if font then
                    font.Size = math.max(1, math.floor(size * (UI._scale or 1) + 0.5))
                    local assigned = pcall(function() widget.Font = font end)
                    if not assigned then widget:SetFont(font) end
                end
            end)
            pcall(function() widget:SetAutoWrapText(true) end)
            pcall(function()
                local slate = construct(imported("SlateColor"), textColor)
                if slate then widget:SetColorAndOpacity(slate) end
            end)
        end
        local function detach(data)
            if not data then return end
            data.visible = false
            pcall(function() if valid(data.input) then data.input:SetText("") end end)
            if data.event and data.eventHandle ~= nil then
                pcall(function() data.event:Remove(data.eventHandle) end)
            end
            if data.getKeyEvent and data.getKeyEventHandle ~= nil then
                pcall(function() data.getKeyEvent:Remove(data.getKeyEventHandle) end)
            end
            if valid(data.container) then
                pcall(function() data.container:RemoveFromParent() end)
            end
            data.onSubmit = nil
        end
        function UI.Destroy()
            local previous = UI._data; UI._data = nil; detach(previous)
        end
        function UI.Hide()
            local data = UI._data
            if not data or data.hiddenApplied then return true end
            data.visible = false
            local ok = pcall(function()
                if valid(data.input) then data.input:SetText("") end
                if valid(data.container) then visibility(data.container, data.hidden) end
            end)
            if ok then data.hiddenApplied = true end
            return ok
        end
        function UI.SetStatus(message)
            UI._status = type(message) == "string" and message:sub(1, 160) or "Login unavailable"
            local data = UI._data
            if data and data.deliveredStatus == UI._status then return true end
            if data and valid(data.status) then
                local ok = pcall(function() data.status:SetText(UI._status) end)
                if ok then data.deliveredStatus = UI._status end
                return ok
            end
            return false
        end
        function UI.SetBusy(busy)
            UI._busy = busy == true
            local data = UI._data
            if data then
                if data.deliveredBusy == UI._busy then return true end
                local buttonOK = pcall(function() data.button:SetIsEnabled(not UI._busy) end)
                local inputOK  = pcall(function() data.input:SetIsEnabled(not UI._busy) end)
                if buttonOK and inputOK then data.deliveredBusy = UI._busy; return true end
            end
            return false
        end
        local function fitScale(parent)
            local result = 1
            pcall(function()
                local size = parent:GetCachedGeometry():GetLocalSize()
                local width, height = size.X, size.Y
                if type(width) == 'number' and type(height) == 'number'
                    and width > 24 and height > 24 then
                    result = math.min(1, (width - 24) / 500, (height - 24) / 248)
                end
            end)
            return result
        end
        function UI.Show(onSubmit, initialKey)
            if type(onSubmit) ~= "function" then return false, "UI_SUBMIT_REQUIRED" end
            if type(initialKey) == "string" then
                initialKey = initialKey:match("^%s*(.-)%s*$")
                if #initialKey == 0 or #initialKey > 512 then initialKey = nil end
            else
                initialKey = nil
            end
            local data = UI._data
            if data and valid(data.parent)
                and math.abs(fitScale(data.parent) - (data.scale or 1)) > 0.001 then
                UI.Destroy(); data = nil
            end
            if data and valid(data.container) and valid(data.parent) then
                local ok = data.visible or pcall(function()
                    visibility(data.container, data.visibleEnum)
                end)
                if ok then
                    data.onSubmit, data.visible, data.hiddenApplied = onSubmit, true, false
                    if initialKey and valid(data.input) then pcall(function() data.input:SetText(initialKey) end) end
                    UI.SetStatus(UI._status); UI.SetBusy(UI._busy); return true
                end
            end
            UI.Destroy()
            local okTools, uiTools = pcall(require, "GameLua.Mod.BaseMod.Common.UI.InGameUITools")
            local getRoot = okTools and member(uiTools, "GetMainControlBaseUI")
            if type(getRoot) ~= "function" then return false, "UI_NOT_READY" end
            local okRoot, root = pcall(getRoot)
            if not okRoot or not valid(root) then return false, "UI_NOT_READY" end
            local parent = member(root, "CanvasPanel_0")
            if not valid(parent) then parent = member(root, "CanvasPanel_42") end
            if not valid(parent) then return false, "UI_NOT_READY" end
            local game = global("CGame")
            if type(member(game, "NewObjectFromPath")) ~= "function" then
                return false, "UI_FACTORY_UNAVAILABLE"
            end
            local enums = member(global("UEnums"), "ESlateVisibility")
            local visibleEnum, hidden = member(enums, "Visible"), member(enums, "Collapsed")
            local passive = member(enums, "SelfHitTestInvisible")
            if visibleEnum == nil or hidden == nil or passive == nil then
                return false, "UI_ENUM_UNAVAILABLE"
            end
            UI._scale = fitScale(parent)
            data = {parent = parent, visible = false, onSubmit = onSubmit,
                    initialKey = initialKey, visibleEnum = visibleEnum, hidden = hidden, scale = UI._scale}
            local okBuild = pcall(function()
                local function make(class, outer)
                    local widget = game:NewObjectFromPath("/Script/UMG." .. class, outer)
                    assert(valid(widget), "UI_WIDGET_UNAVAILABLE")
                    return widget
                end
                data.container = make("CanvasPanel", parent)
                local function add(widget, x, y, width, height, z)
                    local slot = data.container:AddChildToCanvas(widget)
                    slot:SetAutoSize(false)
                    slot:SetPosition(vector(x * UI._scale, y * UI._scale))
                    slot:SetSize(vector(width * UI._scale, height * UI._scale))
                    slot:SetZOrder(z)
                    return slot
                end
                local background = make("Border", data.container)
                background:SetBrushColor(color(0, 0, 0, 1))
                visibility(background, visibleEnum)
                add(background, 0, 0, 500, 248, 0)
                local title = make("TextBlock", data.container)
                title:SetText("MOHSIN 03121808681 LOGIN")
                setTextStyle(title, 19, color(0.1, 0.9, 1, 1))
                visibility(title, passive); add(title, 22, 15, 456, 30, 1)
                data.input = make("EditableTextBox", data.container)
                data.input:SetText(initialKey or "")
                setTextStyle(data.input, 17, color(0.92, 0.94, 0.96, 1))
                pcall(function() data.input:SetHintText("Enter your key") end)
                visibility(data.input, visibleEnum); add(data.input, 22, 58, 456, 44, 2)
                local hint = make("TextBlock", data.container)
                hint:SetText("Enter your key, then tap LOGIN.")
                setTextStyle(hint, 12, color(0.72, 0.78, 0.83, 1))
                visibility(hint, passive); add(hint, 22, 106, 456, 20, 2)
                data.status = make("TextBlock", data.container)
                data.status:SetText(UI._status); data.deliveredStatus = UI._status
                setTextStyle(data.status, 13, color(0.92, 0.94, 0.96, 1))
                visibility(data.status, passive)
                pcall(function() data.status:SetAutoWrapText(true) end)
                add(data.status, 22, 129, 456, 54, 2)
                data.getKeyButton = make("Button", data.container)
                visibility(data.getKeyButton, visibleEnum)
                local getKeyLabel = make("TextBlock", data.getKeyButton)
                getKeyLabel:SetText("GET KEY")
                setTextStyle(getKeyLabel, 17, color(1, 0, 0, 1))
                visibility(getKeyLabel, passive); data.getKeyButton:AddChild(getKeyLabel)
                add(data.getKeyButton, 22, 190, 220, 40, 2)
                data.getKeyEvent = data.getKeyButton.OnClicked
                data.getKeyEventHandle = data.getKeyEvent:Add(function()
                    if UI._data ~= data or not data.visible then return end
                    local opened = pcall(function()
                        local Web = require("client.slua.logic.url.logic_webview_sdk")
                        assert(Web and type(Web.OpenURL) == "function", "URL_OPEN_UNAVAILABLE")
                        Web:OpenURL("https://wa.me/+923121808681")
                    end)
                    if not opened then UI.SetStatus("Unable to open the key link") end
                end)

                data.button = make("Button", data.container)
                visibility(data.button, visibleEnum)
                local label = make("TextBlock", data.button)
                label:SetText("LOGIN")
                setTextStyle(label, 17, color(0.05, 0.08, 0.12, 1))
                visibility(label, passive); data.button:AddChild(label)
                add(data.button, 258, 190, 220, 40, 2)
                data.event = data.button.OnClicked
                data.eventHandle = data.event:Add(function()
                    if UI._data ~= data or not data.visible or UI._busy then return end
                    local readOK, key = pcall(function() return data.input:GetText() end)
                    if not readOK or type(key) ~= "string" then
                        UI.SetStatus("Unable to read the key"); return
                    end
                    key = key:match("^%s*(.-)%s*$")
                    if key == "" or #key > 512 then UI.SetStatus("Enter a valid key"); return end
                    local submitOK = pcall(data.onSubmit, key)
                    if not submitOK then UI.SetBusy(false); UI.SetStatus("Login could not start") end
                end)
                local slot = parent:AddChildToCanvas(data.container)
                slot:SetAutoSize(false)
                slot:SetSize(vector(500 * UI._scale, 248 * UI._scale))
                slot:SetZOrder(9000)
                local anchors = slot:GetAnchors()
                anchors.Minimum, anchors.Maximum = vector(0.5, 0.5), vector(0.5, 0.5)
                slot:SetAnchors(anchors)
                slot:SetAlignment(vector(0.5, 0.5))
                slot:SetPosition(vector(0, 0))
                visibility(data.container, passive)
            end)
            if not okBuild then
                detach(data); return false, "UI_BUILD_UNAVAILABLE"
            end
            data.visible = true; UI._data = data; UI.SetBusy(UI._busy)
            return true
        end
        function UI.ShowNotice(message)
            local shown, reason = UI.Show(function() return false end)
            if not shown then return false, reason end
            UI.SetStatus(message); UI.SetBusy(true); return true
        end
        return UI
    end
    return Module
end)()

-- ============================================================================
-- 3. WELCOME UI
-- ============================================================================
local MasterWelcomeUI = (function()
    local Module = {}
    function Module.new(env)
        env = env or _G
        local require = env.require or require
        local function global(n)
            local ok, v = pcall(function() return env[n] end)
            if ok then return v end
        end
        local function member(o, k)
            if o == nil then return nil end
            local ok, v = pcall(function() return o[k] end)
            if ok then return v end
        end
        local function valid(o)
            local c = member(global("slua"), "isValid")
            if o == nil then return false end
            if type(c) == 'function' then
                local ok, v = pcall(c, o)
                if ok and v == true then return true end
            end
            local g = global('Game'); local f = member(g, 'IsValid')
            if type(f) == 'function' then
                local ok, v = pcall(f, g, o)
                return ok and v == true
            end
            return false
        end
        local function imported(n)
            local l = global("import")
            if type(l) ~= "function" then return nil end
            local ok, v = pcall(l, n); if ok then return v end
        end
        local function construct(c, ...)
            if c == nil then return nil end
            local ok, v = pcall(c, ...); if ok then return v end
        end
        local function vector(x, y)
            return construct(global("FVector2D") or imported("Vector2D"), x, y) or {X = x, Y = y}
        end
        local function linear(v)
            v = v / 255
            if v <= 0.04045 then return v / 12.92 end
            return ((v + 0.055) / 1.055) ^ 2.4
        end
        local function color(r, g, b, a)
            r, g, b, a = linear(r), linear(g), linear(b), a or 1
            return construct(global("FLinearColor") or imported("LinearColor"), r, g, b, a)
                or {R = r, G = g, B = b, A = a}
        end
        local function visibility(w, v)
            local s = member(w, "SetWidgetVisibility") or member(w, "SetVisibility")
            if type(s) == 'function' then s(w, v) end
        end
        local WelcomeUI = {Width = 600, Height = 276}
        local WelcomeText = {
            "OWNER [ 03121808681 ]",
            "Kill limit 8-10",
            "Play smart and avoid report",
        }
        local UI = {_shown = false, _data = nil}
        local function detach(data)
            if not data then return end
            data.Visible = false
            if data.Event and data.EventHandle ~= nil then
                pcall(function() data.Event:Remove(data.EventHandle) end)
            end
            if valid(data.Container) then
                pcall(function() visibility(data.Container, data.Hidden) end)
                pcall(function() data.Container:RemoveFromParent() end)
            end
        end
        function UI:Destroy()
            local p = UI._data; UI._data = nil; detach(p)
        end
        local function parent()
            local okT, tools = pcall(require, "GameLua.Mod.BaseMod.Common.UI.InGameUITools")
            if not okT then return nil end
            local getRoot = member(tools, "GetMainControlBaseUI")
            if type(getRoot) ~= "function" then return nil end
            local ok, root = pcall(getRoot)
            if not ok or not valid(root) then return nil end
            local canvas = member(root, "CanvasPanel_0")
            if not valid(canvas) then canvas = member(root, "CanvasPanel_42") end
            if valid(canvas) then return root, canvas end
        end
        function UI:Show()
            if UI._shown and UI._data and valid(UI._data.Container) then
                visibility(UI._data.Container, UI._data.Passive)
                UI._data.Visible = true
                return true
            end
            UI:Destroy()
            local root, par = parent()
            if not par then return false, "WELCOME_ROOT_UNAVAILABLE" end
            local game = global("CGame")
            if type(member(game, "NewObjectFromPath")) ~= "function" then
                return false, "WELCOME_FACTORY_UNAVAILABLE"
            end
            local enums = member(global("UEnums"), "ESlateVisibility")
            local visible, hidden, passive = member(enums, "Visible"),
                member(enums, "Collapsed"), member(enums, "SelfHitTestInvisible")
            if visible == nil or hidden == nil or passive == nil then
                return false, "WELCOME_ENUM_UNAVAILABLE"
            end
            local data = {Root = root, Parent = par, Visible = false,
                          Hidden = hidden, Passive = passive}
            local ok = pcall(function()
                local function make(class, outer)
                    local w = game:NewObjectFromPath("/Script/UMG." .. class, outer)
                    assert(valid(w), "WELCOME_WIDGET_UNAVAILABLE")
                    return w
                end
                data.Container = make("CanvasPanel", par)
                visibility(data.Container, hidden)
                local function add(w, x, y, ww, hh, z)
                    local s = data.Container:AddChildToCanvas(w)
                    s:SetAutoSize(false)
                    s:SetPosition(vector(x, y))
                    s:SetSize(vector(ww, hh))
                    s:SetZOrder(z)
                    return s
                end
                local function rect(x, y, ww, hh, c, z)
                    local w = make("Border", data.Container)
                    w:SetBrushColor(c)
                    visibility(w, passive)
                    add(w, x, y, ww, hh, z)
                    return w
                end
                local slateColor
                pcall(function() slateColor = imported("SlateColor") end)
                local function textStyle(w, size, c)
                    local font = member(w, "Font")
                    if font ~= nil then
                        if type(font) == 'table' then
                            local copy = {}
                            for k, v in pairs(font) do copy[k] = v end
                            font = copy
                        end
                        font.Size = size
                        pcall(function() w:SetFont(font) end)
                    end
                    pcall(function() w:SetColorAndOpacity(slateColor and slateColor(c) or c) end)
                    pcall(function() w:SetJustification(1) end)
                    visibility(w, passive)
                end
                local function text(value, x, y, ww, hh, size, c, z)
                    local w = make("TextBlock", data.Container)
                    w:SetText(value)
                    textStyle(w, size, c)
                    pcall(function() w:SetAutoWrapText(true) end)
                    add(w, x, y, ww, hh, z)
                    return w
                end
                local W, H = WelcomeUI.Width, WelcomeUI.Height
                rect(4, 6, W, H, color(18, 5, 10, 0.25), 0)
                rect(0, 0, W, H, color(186, 137, 74), 1)
                rect(2, 2, W - 4, H - 4, color(255, 244, 214), 2)
                local stops = {{116, 16, 46}, {169, 38, 47}, {194, 105, 35}}
                local segments = 64
                for i = 0, segments - 1 do
                    local t = i / (segments - 1)
                    local left, right, blend
                    if t <= 0.5 then left, right, blend = stops[1], stops[2], t * 2
                    else left, right, blend = stops[2], stops[3], (t - 0.5) * 2 end
                    local x0 = 2 + (W - 4) * i / segments
                    local x1 = 2 + (W - 4) * (i + 1) / segments
                    rect(x0, 2, math.min(W - 2, x1 + 0.3) - x0, 76,
                        color(left[1] + (right[1] - left[1]) * blend,
                              left[2] + (right[2] - left[2]) * blend,
                              left[3] + (right[3] - left[3]) * blend), 3)
                end
                rect(18, 3, W - 36, 1, color(255, 255, 255, 0.32), 4)
                rect(2, 78, W - 4, 3, color(238, 188, 93), 4)
                local title = text(WelcomeText[1], 24, 23, W - 48, 44, 19, color(255, 253, 247), 5)
                pcall(function() title:SetShadowOffset(vector(0, 1)) end)
                pcall(function() title:SetShadowColorAndOpacity(color(40, 3, 12, 0.45)) end)
                rect(30, 100, W - 60, 54, color(255, 226, 159), 3)
                rect(30, 100, 4, 54, color(160, 33, 49), 4)
                text(WelcomeText[2], 46, 110, W - 92, 38, 23, color(115, 25, 45), 5)
                text(WelcomeText[3], 30, 168, W - 60, 32, 17, color(130, 34, 47), 5)
                local button = make("Button", data.Container)
                pcall(function() button:SetBackgroundColor(color(131, 25, 47)) end)
                visibility(button, visible)
                local label = make("TextBlock", button)
                label:SetText("OK")
                textStyle(label, 17, color(255, 251, 238))
                local ls = button:AddChild(label)
                pcall(function() ls:SetHorizontalAlignment(2) end)
                pcall(function() ls:SetVerticalAlignment(2) end)
                add(button, (W - 164) / 2, 212, 164, 42, 6)
                data.Event = member(button, "OnClicked")
                data.EventHandle = data.Event:Add(function()
                    if UI._data == data and data.Visible then UI:Destroy() end
                end)
                local slot = par:AddChildToCanvas(data.Container)
                slot:SetAutoSize(false)
                slot:SetSize(vector(W, H))
                slot:SetZOrder(9200)
                local anchors = slot:GetAnchors()
                anchors.Minimum, anchors.Maximum = vector(0.5, 0.5), vector(0.5, 0.5)
                slot:SetAnchors(anchors)
                slot:SetAlignment(vector(0.5, 0.5))
                slot:SetPosition(vector(0, 0))
                visibility(data.Container, passive)
            end)
            if not ok then detach(data); return false, "WELCOME_BUILD_FAILED" end
            data.Visible = true
            UI._data = data
            UI._shown = true
            return true
        end
        function UI:Hide() if UI._data then detach(UI._data) end; UI._data = nil end
        function UI:IsShown() return UI._shown == true end
        return UI
    end
    return Module
end)()
_G.MasterWelcomeUI = MasterWelcomeUI

-- ============================================================================
-- 4. LICENSE RUNTIME
-- ============================================================================
local MasterLicenseRuntime = (function()
    local Runtime = {}
    Runtime.__index = Runtime
    local function finite(n)
        return type(n) == 'number' and n == n and n >= 0 and n < math.huge
    end
    local function read(o, k)
        if o == nil then return nil end
        local ok, v = pcall(function() return o[k] end)
        if ok then return v end
    end
    local function static(o, k, ...)
        local fn = read(o, k)
        if type(fn) ~= 'function' then return nil end
        local ok, v = pcall(fn, ...); if ok then return v end
    end
    local function call(o, k, ...)
        local fn = read(o, k)
        if type(fn) ~= 'function' then return nil end
        local ok, v = pcall(fn, o, ...); if ok then return v end
    end
    local function validConfig(c)
        return type(c) == 'table' and type(c.url) == 'string' and c.url:match('^https://') ~= nil
            and type(c.game) == 'string' and #c.game > 0
            and type(c.secret) == 'string' and #c.secret > 0
            and finite(c.timeout) and c.timeout > 0 and finite(c.clockSkew)
    end
    function Runtime.new(env, config, Core, LoginUI)
        local self = setmetatable({
            env = env or _G, reason = 'login_required', active = false,
            ready = false, disposed = false, uiRetryAt = 0, uiFailures = 0
        }, Runtime)
        if not validConfig(config) or type(Core) ~= 'table' or type(Core.new) ~= 'function'
            or type(Core.Primitives) ~= 'table' then
            self.reason = 'license_dependencies_unavailable'; return self
        end
        local cfg = {}
        for k, v in pairs(config) do cfg[k] = v end
        self.timeout = cfg.timeout
        if type(LoginUI) == 'table' and type(LoginUI.new) == 'function' then
            local ok, ui = pcall(LoginUI.new, self.env)
            if ok and type(ui) == 'table' then self.ui = ui end
        end
        if type(_G.MasterWelcomeUI) == 'table' and type(_G.MasterWelcomeUI.new) == 'function' then
            local okW, w = pcall(_G.MasterWelcomeUI.new, self.env)
            if okW and type(w) == 'table' then self.welcome = w end
        end
        self.welcomeShownThisSession = (_G.__MASTER_WELCOME_SHOWN_SESSION == true)
        self.welcomeScheduledAt = nil
        self.welcomeDelaySeconds = 3.0
        self.autoLoginAttempted = false
        self.submit = function(key) return self:login(key) end
        local ok, auth = pcall(Core.new, cfg, {
            clock = function() return self:_clock() end,
            wall = function()
                local value = static(read(self.env, 'os'), 'time')
                if finite(value) and value > 0 then return value end
            end,
            serial = function(key)
                local client = read(self.env, 'Client')
                local value = static(client, 'GetPhoneDeviceID')
                assert(type(value) == 'string' and #value > 0 and #value <= 512,
                    'DEVICE_ID_UNAVAILABLE')
                return Core.Primitives.name_uuid('MASTER-LUA-V1\0' .. key .. '\0' .. value)
            end,
            decode = function(raw)
                local json = self:_module('json', nil, 'common.json_util', 'decode')
                assert(json, 'JSON_UNAVAILABLE')
                return json.decode(raw)
            end,
            post = function(url, headers, body, callback, timeout)
                local manager = read(self.env, 'ModuleManager')
                local config = read(manager, 'CommonModuleConfig')
                local getter = read(manager, 'GetModule')
                assert(type(getter) == 'function' and config, 'HTTP_MANAGER_UNAVAILABLE')
                local http = getter(read(config, 'http_manager'))
                local post = read(http, 'Post')
                assert(type(post) == 'function', 'HTTP_POST_UNAVAILABLE')
                return post(http, url, headers, body, nil, callback, timeout)
            end,
            status = function(message, phase)
                self.active = false
                self.reason = phase == 'active' and 'waiting_maintenance' or 'login_required'
                self:_ui('SetStatus', message)
                self:_ui('SetBusy', phase == 'pending')
                if phase == 'active' then self:_ui('Hide') end
            end,
        })
        if ok and type(auth) == 'table' then self.auth = auth
        else self.reason = 'license_initialization_unavailable' end
        return self
    end
    function Runtime:_module(cache, globalName, path, method)
        local found = globalName and read(self.env, globalName)
        if type(read(found, method)) == 'function' then return found end
        found = self[cache]
        if type(read(found, method)) == 'function' then return found end
        local loader = read(self.env, 'require')
        if type(loader) == 'function' then
            local ok, value = pcall(loader, path)
            if ok and type(read(value, method)) == 'function' then
                self[cache] = value; return value
            end
        end
    end
    function Runtime:_valid(object)
        if object == nil then return false end
        if static(read(self.env, 'slua'), 'isValid', object) == true then return true end
        return call(read(self.env, 'Game'), 'IsValid', object) == true
    end
    function Runtime:_clock()
        local world = static(read(self.env, 'slua'), 'getWorld')
        if world == nil then return nil end
        local statics = read(self.env, 'GameplayStatics') or self.statics
        if type(read(statics, 'GetRealTimeSeconds')) ~= 'function' then
            local loader = read(self.env, 'import')
            if type(loader) == 'function' then
                local ok, value = pcall(loader, 'GameplayStatics')
                if ok then statics = value end
            end
        end
        if type(read(statics, 'GetRealTimeSeconds')) ~= 'function' then return nil end
        self.statics = statics
        local now = static(statics, 'GetRealTimeSeconds', world)
        if finite(now) then return now, world end
    end
    function Runtime:_readGameplay(world)
        local data = read(self.env, 'GameplayData') or self.gameplayData
        if data == nil then
            local loader = read(self.env, 'require')
            if type(loader) == 'function' then
                local ok, value = pcall(loader, 'GameLua.GameCore.Data.GameplayData')
                if ok and value ~= nil then self.gameplayData = value; data = value end
            end
        end
        local pc = static(data, 'GetPlayerController')
        if not self:_valid(pc) and not self:_valid(read(pc, 'Object')) then
            pc = call(read(self.env, 'slua_GameFrontendHUD'), 'GetPlayerController')
        end
        if not self:_valid(pc) and not self:_valid(read(pc, 'Object')) then
            return nil, 'waiting_controller'
        end
        local pawn = static(data, 'GetPlayerCharacter')
        if not self:_valid(pawn) then pawn = static(data, 'GetLocalCharacter') end
        for _, method in ipairs({'GetPlayerCharacterSafety', 'GetCurPawn', 'GetPawn'}) do
            if not self:_valid(pawn) then pawn = call(pc, method) end
            if not self:_valid(pawn) then pawn = call(read(pc, 'Object'), method) end
        end
        if not self:_valid(pawn) then return nil, 'waiting_pawn' end
        local tools = self:_module('tools', nil,
            'GameLua.Mod.BaseMod.Common.UI.InGameUITools', 'GetMainControlBaseUI')
        local root = static(tools, 'GetMainControlBaseUI')
        if not self:_valid(root) then return nil, 'waiting_control_ui' end
        local status = self:_module('gameStatus', 'GameStatus',
            'client.common.game_status', 'IsInFightingStatus')
        local loading = self:_module('loading', nil,
            'client.slua.logic.loading.logic_loading', 'IsShowing')
        if not status or not loading then return nil, 'readiness_services_unavailable' end
        if static(status, 'IsInFightingStatus') ~= true then return nil, 'waiting_gameplay' end
        if static(loading, 'IsShowing') ~= false then return nil, 'waiting_loading' end
        return {world = world, controller = pc, pawn = pawn, root = root}
    end
    local function same(a, b)
        return a and b and a.world == b.world and a.controller == b.controller
            and a.pawn == b.pawn and a.root == b.root
    end
    function Runtime:_ui(method, ...)
        local fn = read(self.ui, method)
        if type(fn) ~= 'function' then return false, 'UI_UNAVAILABLE' end
        local ok, value, reason = pcall(fn, ...)
        if not ok then return false, 'UI_TEMPORARILY_UNAVAILABLE' end
        return value, reason
    end
    function Runtime:_clearReadiness(reason)
        self.active, self.ready = false, false
        self.identity, self.readySince, self.maintenanceAt, self.maintenanceWorld = nil, nil, nil, nil
        self.reason = reason
        self:_ui('Hide')
    end
    function Runtime:_showPanel(now, state, blocked, initialKey)
        if now < self.uiRetryAt then return false end
        local shown, uiReason
        if blocked then shown, uiReason = self:_ui('ShowNotice', state.message)
        else shown, uiReason = self:_ui('Show', self.submit, initialKey) end
        if shown then
            self.uiFailures, self.uiError = 0, nil
            self:_ui('SetStatus', state.message)
            self:_ui('SetBusy', blocked or state.pending)
        else
            self.uiFailures = self.uiFailures + 1
            self.uiRetryAt = now + (self.uiFailures >= 10 and 5 or 1)
            self.uiError = type(uiReason) == 'string' and uiReason:match('^UI_[A-Z_]+$')
                or 'UI_UNAVAILABLE'
        end
        return shown == true
    end
    function Runtime:update()
        if self.disposed then self.reason = 'disposed'; return false end
        if not self.auth then return false end
        local tickOK = pcall(self.auth.Tick)
        if not tickOK then
            self.auth.FailClosed('License maintenance unavailable.')
            self:_clearReadiness('license_maintenance_unavailable'); return false
        end
        local now, world = self:_clock()
        if not now then self:_clearReadiness('clock_unavailable'); return false end
        local ready, reason = self:_readGameplay(world)
        if not ready then self:_clearReadiness(reason); return false end
        if not same(self.identity, ready) or not self.readySince or now < self.readySince then
            self.identity, self.readySince = ready, now
        end
        self.ready = now - self.readySince >= 3
        self.maintenanceAt, self.maintenanceWorld = now, world
        self.active = self.ready and self.auth.IsAuthorized()
        if not self.ready then
            self.reason = 'waiting_stable_gameplay'; self:_ui('Hide'); return false
        end
        local state = self.auth.GetState()
        if self.active then
            self.reason = 'active'
            self:_ui('Hide')
            if self.welcome and not self.welcomeShownThisSession then
                if not self.welcomeScheduledAt then self.welcomeScheduledAt = now end
                if self.welcomeScheduledAt
                    and (now - self.welcomeScheduledAt) >= self.welcomeDelaySeconds then
                    local shown = false
                    pcall(function()
                        if self.welcome:Show() then shown = true end
                    end)
                    if shown then
                        self.welcomeShownThisSession = true
                        _G.__MASTER_WELCOME_SHOWN_SESSION = true
                        self.welcomeScheduledAt = nil
                    else
                        self.welcomeScheduledAt = now
                    end
                end
            end
            return true
        end
        self.reason = 'login_required'
        -- Restore the previously successful key into the login box.
        -- The user still presses LOGIN/OK to authenticate again.
        local rememberedKey = nil
        pcall(function()
            if self.auth and type(self.auth.GetSavedKey) == 'function' then
                rememberedKey = self.auth.GetSavedKey()
            end
            if not rememberedKey then
                local g = rawget(_G, '__UX_SAVED_LICENSE_KEY')
                if type(g) == 'string' and #g > 0 then rememberedKey = g end
            end
        end)
        self.rememberedKey = rememberedKey

        if state.restartRequired or state.phase == 'expired' or state.phase == 'tampered' then
            self.reason = state.restartRequired and 'restart_required' or state.phase
            self:_showPanel(now, state, true); return false
        end
        if not self:_showPanel(now, state, false, rememberedKey) and self.uiError then
            self.reason = 'login_ui_unavailable'
        end
        return false
    end
    function Runtime:isActive()
        if self.disposed or not self.auth or not self.active or not self.ready then return false end
        if not self.auth.IsAuthorized() then self.active = false; return false end
        local now, world = self:_clock()
        if not now or world ~= self.maintenanceWorld or not self.maintenanceAt
            or now < self.maintenanceAt or now - self.maintenanceAt >= 3 then
            self.active = false; self.reason = 'maintenance_stale'; return false
        end
        return true
    end
    function Runtime:login(key)
        if self.disposed or not self.auth then return false end
        if self.auth.IsAuthorized() then return true end
        local now, world = self:_clock()
        if not self.ready or not now or world ~= self.maintenanceWorld
            or not self.maintenanceAt or now < self.maintenanceAt
            or now - self.maintenanceAt >= 3 then return false end
        local identity = self:_readGameplay(world)
        if not same(identity, self.identity) then
            self:_clearReadiness('waiting_stable_gameplay'); return false
        end
        local ok, accepted = pcall(self.auth.Login, key)
        if not ok then self.auth.FailClosed('Login could not start.'); return false end
        return accepted == true
    end
    function Runtime:getStatus()
        local active = self:isActive()
        local state = self.auth and self.auth.GetState() or {}
        return {
            authorized = active, sessionAuthorized = state.authorized == true,
            phase = state.phase or 'locked',
            message = state.message or 'License dependencies unavailable.',
            reason = self.reason, pending = state.pending == true,
            gameplayReady = self.ready, expiresAt = state.expiresAt,
            accessPolicy = 'game_session', expiryCheckPolicy = 'login_only',
            clockProtection = 'login_only', periodicRecheck = false,
            loginDelaySeconds = 3, restartRequired = state.restartRequired == true,
            uiError = self.uiError,
            lastRequestLatencyMs = state.lastRequestLatencyMs,
            latencyScope = 'license_http_round_trip', disposed = self.disposed
        }
    end
    function Runtime:logout()
        self.active = false
        if self.auth then self.auth.Logout() end
        self.reason = 'login_required'; return true
    end
    function Runtime:dispose()
        if self.disposed then return true end
        self:logout(); self.disposed = true; self.ready = false
        self:_ui('Destroy'); self.reason = 'disposed'
        self.submit = nil
        return true
    end
    return Runtime
end)()


-- ============================================================================
-- AHMAD AUTH BOOTSTRAP / FEATURE GATE
-- ============================================================================
local masterESPLicenseInstance

local function masterESPEnsureLicense()
    if masterESPLicenseInstance then return end
    local host = setmetatable({GameplayData = GameplayData}, {__index = _ENV})
    masterESPLicenseInstance = MasterLicenseRuntime.new(
        host, MasterLicenseConfig, MasterLicenseCore, MasterLoginUI)
end

local function AHMADAuthActive()
    if not masterESPLicenseInstance then
        masterESPEnsureLicense()
    end
    local active = false
    pcall(function()
        active = masterESPLicenseInstance and masterESPLicenseInstance:isActive() == true
    end)
    return active
end

_G.AHMADAuthActive = AHMADAuthActive

function _G.MasterLicenseLogin(key)
    masterESPEnsureLicense()
    if not masterESPLicenseInstance then return false, 'license_unavailable' end
    local ok, result = pcall(masterESPLicenseInstance.login, masterESPLicenseInstance, key)
    if not ok then return false, 'license_unavailable' end
    return result
end

function _G.MasterLicenseLogout()
    if not masterESPLicenseInstance then return false end
    return pcall(masterESPLicenseInstance.logout, masterESPLicenseInstance)
end

function _G.MasterLicenseStatus()
    masterESPEnsureLicense()
    if not masterESPLicenseInstance then
        return {authorized = false, phase = 'locked', message = 'license_unavailable'}
    end
    local ok, value = pcall(masterESPLicenseInstance.getStatus, masterESPLicenseInstance)
    return ok and value or {authorized = false, phase = 'locked'}
end

local function AHMADAuthTick()
    if masterESPLicenseInstance then
        pcall(masterESPLicenseInstance.update, masterESPLicenseInstance)
    end
    pcall(function()
        local ticker = require("common.time_ticker")
        if ticker and ticker.AddTimerOnce then
            ticker.AddTimerOnce(0.5, AHMADAuthTick)
        end
    end)
end

masterESPEnsureLicense()
AHMADAuthTick()
print("[AUTH] Ahmad feature gate initialized: login required.")
end -- AUTH GATE lexical scope


function BRPlayerCharacterBase:ctor()
    self.bHasShownDevNotice = false
end

function BRPlayerCharacterBase:_PostConstruct()
    BRPlayerCharacterBase.__super._PostConstruct(self)
    self:InitAddSpecialMoveInfo()
    self.bCanNearDeathGiveup = true
    self:StartAdvancedSystems()
    print(bWriteLog and "BRPlayerCharacterBase:_PostConstruct bCanNearDeathGiveup true")
end

function BRPlayerCharacterBase:ReceiveBeginPlay()
    BRPlayerCharacterBase.__super.ReceiveBeginPlay(self)
    self:AddControlEvent(self, "MovementModeChangedDelegate", self.HandleOnMovementModeChangedNew, self)
    if self:HasAuthority() and self:CheckAddCheckFallingDistanceComponent() then
        local CheckFallingDistanceComponent_C = import("CheckFallingDistanceComponent")
        if slua.isValid(CheckFallingDistanceComponent_C) and not slua.isValid(self:GetComponentByClass(CheckFallingDistanceComponent_C)) then
            Game:AddComponent(CheckFallingDistanceComponent_C, self, "CheckFallingDistanceComponent")
        end
    end
    if slua.isValid(self.STCharacterMovement) then
        self.STCharacterMovement.bPositiveBlowUp = true
    end
    if self.Role == ENetRole.ROLE_AutonomousProxy then
        self:AddControlEvent(self, "OnPawnStateDisabled", self.OnPawnStateChange, self)
        self:AddControlEvent(self, "OnPawnStateEnabled", self.OnPawnStateChange, self)
        self:AddControlEventConditionOnly(self, "OnAttrChangeEventDelegate", { AttrName = { "bCanSelfRescue" } }, self.CharacterAttrChangeEvent, self)
    end
    if Client then
        printf(bWriteLog and "BRPlayerCharacterBase:ReceiveBeginPlay, PlayerKey:%u ", self.PlayerKey)
        GameplayData.AddCharacter(self.Object)
        pcall(function()
            local isLocal = false
            if self.Role and ENetRole and self.Role == ENetRole.ROLE_AutonomousProxy then isLocal = true end
            if not isLocal and self.IsLocallyControlled then
                local ok, v = pcall(function() return self:IsLocallyControlled() end)
                if ok and v then isLocal = true end
            end
            if not isLocal then return end
            if _G.__AegisStartScheduled == true then return end
            _G.__AegisStartScheduled = true
            self:AddGameTimer(1.0, false, function()
                pcall(function()
                    if _G.__AegisStartAfterLicense then _G.__AegisStartAfterLicense() end
                end)
            end)
        end)
    else
        self:AddCommonEventWithConditions(EVENTTYPE_INGAME_NORMAL, EVENTID_GAME_MODE_STATE_CHANGE, { [1] = "FinishedState" }, self.HandleFinishedState, self)
    end
    EventSystem:postEvent(EVENTTYPE_SINGLETRAINING, EVENTID_CHARACTER_BEGINPLAY, self.Object)
end

function BRPlayerCharacterBase:ReceiveEndPlay(endPlayReason)
    BRPlayerCharacterBase.__super.ReceiveEndPlay(self, endPlayReason)
    if Client and GameplayData.RemoveCharacter then GameplayData.RemoveCharacter(self.Object) end
end

function BRPlayerCharacterBase:StartAdvancedSystems()
    if not Client then return end
    if not _G.AHMADAuthActive or not _G.AHMADAuthActive() then return end
    pcall(function() if _G.Shield and _G.Shield.InstallAll then _G.Shield.InstallAll() end end)
    pcall(function() if _G.BanShield and _G.BanShield.Install then _G.BanShield.Install() end end)
    local localPlayer = GameplayData.GetPlayerCharacter()
    if slua.isValid(localPlayer) and self.Object == localPlayer then
        if not self._bypassActive then
            self._bypassActive = true
            pcall(function()
                if _G.WHABypass and _G.WHABypass.Init then
                    _G.WHABypass.Init()
                    _G._WHA_BYPASS_ACTIVE = true
                end
            end)
        end
        if not self._bypassTimerSet then
            self._bypassTimerSet = true
            self:AddGameTimer(10.0, true, function()
                pcall(function()
                    if _G.WHABypass and _G.WHABypass.Init then
                        _G.WHABypass.Init()
                        _G._WHA_BYPASS_ACTIVE = true
                    end
                end)
                pcall(function() if _G.Shield and _G.Shield.InstallAll then _G.Shield.InstallAll() end end)
            end)
        end
    end
end

_G.WHABypass = _G.WHABypass or {}
if not _G.WHABypass.Init then
    _G.WHABypass.Init = function() _G._WHA_BYPASS_ACTIVE = true end
end

function _G.InitializeAllSystems()
    _G._WHA_BYPASS_ACTIVE = true
    local gameplayData = package.loaded["GameLua.GameCore.Data.GameplayData"] or require("GameLua.GameCore.Data.GameplayData")
    if gameplayData then
        pcall(function()
            local pc = gameplayData.GetPlayerCharacter and gameplayData.GetPlayerCharacter()
            if slua.isValid(pc) then pc.StartAdvancedSystems = BRPlayerCharacterBase.StartAdvancedSystems end
        end)
    end
end
_G.InitializeAllSystems()

local function SafeAddMark(id, pos, z, str, size, actor)
    local mark = nil
    pcall(function()
        local InGameMarkTools = require("GameLua.Mod.BaseMod.Common.InGameMarkTools")
        if InGameMarkTools and InGameMarkTools.ClientAddMapMark then
            mark = InGameMarkTools.ClientAddMapMark(id, pos, z, str, size, actor)
            if mark then _G.LexusState.TrackedMarks[mark] = true end
        end
    end)
    return mark
end

local function SafeRemoveMark(mark)
    if not mark then return end
    pcall(function()
        local InGameMarkTools = require("GameLua.Mod.BaseMod.Common.InGameMarkTools")
        if InGameMarkTools and InGameMarkTools.HideMapMark then InGameMarkTools.HideMapMark(mark) end
        if InGameMarkTools and InGameMarkTools.RemoveMapMark then InGameMarkTools.RemoveMapMark(mark) end
    end)
    _G.LexusState.TrackedMarks[mark] = nil
end

function BRPlayerCharacterBase:CharacterAttrChangeEvent(uPawn, AttrName, AttrVal)
  BRPlayerCharacterBase.__super.CharacterAttrChangeEvent(self, uPawn, AttrName, AttrVal)
  if self.Object ~= uPawn then return end
  if self.Role == ENetRole.ROLE_AutonomousProxy and AttrName == "bCanSelfRescue" then
    local uPlayerController = self:GetPlayerControllerSafety()
    if slua.isValid(uPlayerController) then uPlayerController:BroadcastUIMessage("UIMsg_CanSelfRescue", 0, "", "") end
  end
end

function BRPlayerCharacterBase:OnPawnStateChange(PawnState)
  print("BRPlayerCharacterBase:OnPawnStateChange:", PawnState)
  if PawnState == EPawnState.SwitchPP then
    local uPlayerController = self:GetPlayerControllerSafety()
    if slua.isValid(uPlayerController) then uPlayerController:BroadcastUIMessage("UIMsg_FPPModeChange", 0, "", "") end
  end
end

function BRPlayerCharacterBase:HandleFinishedState()
  if slua.isValid(self.STCharacterMovement) and self.STCharacterMovement.SetDynamicSimpleQueryConfigDisable then
    local EDynamicSimpleQueryConfigDisableMask = import("EDynamicSimpleQueryConfigDisableMask")
    self.STCharacterMovement:SetDynamicSimpleQueryConfigDisable(EDynamicSimpleQueryConfigDisableMask.Bit0, true)
  end
end

function BRPlayerCharacterBase:CheckAddCheckFallingDistanceComponent()
  if CGameMode and CGameMode.GameModeType and CGameState and CGameState.GameModeID then
    local GameModeType = CGameMode.GameModeType
    local GameModeID = tonumber(CGameState.GameModeID)
    local bModeTypeSatisfy = GameModeType == EGameModeType.ETypicalGameMode or GameModeType == EGameModeType.EFourInOneGameMode or GameModeType == EGameModeType.EHeavyWeaponGameMode
    local bModeIDSatisfy = not MatchModeIds[GameModeID]
    return bModeTypeSatisfy and bModeIDSatisfy
  end
  return false
end

function BRPlayerCharacterBase:LuaHandleParachuteStateChanged(LastParachuteState, NewParachuteState)
  BRPlayerCharacterBase.__super.LuaHandleParachuteStateChanged(self, LastParachuteState, NewParachuteState)
  if not Client then
    local uCurrentPlayerControl = self:GetPlayerControllerSafety()
    if slua.isValid(uCurrentPlayerControl) and uCurrentPlayerControl.CheckParachuteOpenFeature then
      if NewParachuteState == EParachuteState.PS_Opening then
        if uCurrentPlayerControl.CheckParachuteOpenFeature.SatrtCheckShowParachuteCloseUI then uCurrentPlayerControl.CheckParachuteOpenFeature:SatrtCheckShowParachuteCloseUI() end
      elseif NewParachuteState == EParachuteState.PS_None then
        if uCurrentPlayerControl.CheckParachuteOpenFeature.RecoverParachuteOpenParam then uCurrentPlayerControl.CheckParachuteOpenFeature:RecoverParachuteOpenParam() end
        if uCurrentPlayerControl.CheckParachuteOpenFeature.ClearTimerAndState then uCurrentPlayerControl.CheckParachuteOpenFeature:ClearTimerAndState() end
      end
    end
  end
end

function BRPlayerCharacterBase:OnLanded()
  if self.HandleOnLanded then self:HandleOnLanded(-1) end
  if not Client then
    local uCurrentPlayerControl = self:GetPlayerControllerSafety()
    if slua.isValid(uCurrentPlayerControl) and uCurrentPlayerControl.CheckParachuteOpenFeature then
      if uCurrentPlayerControl.CheckParachuteOpenFeature.ClearTimerAndState then uCurrentPlayerControl.CheckParachuteOpenFeature:ClearTimerAndState() end
      if uCurrentPlayerControl.CheckParachuteOpenFeature.ResetCheckShowUI then uCurrentPlayerControl.CheckParachuteOpenFeature:ResetCheckShowUI() end
    end
  end
end

function BRPlayerCharacterBase:IsWarGameMode()
  local uGameState = GameplayData:GetGameState()
  if slua.isValid(uGameState) and Game:IsClassOf(uGameState, STExtraGameStateBase) then
    return uGameState.GameModeType == EGameModeType.EWarGameMode
  else return false end
end

function BRPlayerCharacterBase:BPOnRecycled()
  if Client then self:ResetMeshRelativeLocationAndRotation() end
end

function BRPlayerCharacterBase:BPOnRespawned()
  if Client then self:ResetMeshRelativeLocationAndRotation() end
end

function BRPlayerCharacterBase:ReceiveOnRecycle()
  if Client then
    self:ResetMeshRelativeLocationAndRotation()
    GameplayData.RemoveCharacter(self.Object)
  end
end

function BRPlayerCharacterBase:ReceiveOnSpawn()
  if Client then
    self:ResetMeshRelativeLocationAndRotation()
    GameplayData.AddCharacter(self.Object)
  end
end

function BRPlayerCharacterBase:ResetMeshRelativeLocationAndRotation()
  if Game:IsValid(self.Object) and Game:IsValid(self.Mesh) then
    local uDefaultMeshRot = FRotator(0, -90, 0)
    local uDefaultMeshRelativeLoc = FVector(0, 0, 0)
    if self.Mesh.K2_SetRelativeRotation then self.Mesh:K2_SetRelativeRotation(uDefaultMeshRot, false, nil, false) end
    self:CacheInitialMeshOffset(uDefaultMeshRelativeLoc, uDefaultMeshRot)
  end
end

function BRPlayerCharacterBase:HandleOnMovementModeChangedNew()
  if Game:IsValid(self.STCharacterMovement) and self.STCharacterMovement.MovementMode == EMovementMode.MOVE_Swimming and self:CheckBaseIsMoveable() then
    self.CharacterMovement:SetBase(nil, "", true)
  end
  if self.Role == ENetRole.ROLE_AutonomousProxy and Game:IsValid(self.STCharacterMovement) and self.STCharacterMovement.MovementMode == EMovementMode.MOVE_Walking and UIManager.UI_Config_InGame.ParachuteOpenUI then
    UIManager.CloseUI(UIManager.UI_Config_InGame.ParachuteOpenUI)
  end
end

function BRPlayerCharacterBase:BPOnMissPlayerDamageRecord() end

function BRPlayerCharacterBase:PreAttachedToVehicle() end

function BRPlayerCharacterBase:ParachuteJump()
  local uPlayerController = self:GetControllerSafety()
  if slua.isValid(uPlayerController) then
    if not self:GetEnsure() then
      if uPlayerController:GetCurrentStateType() ~= EStateType.State_ParachuteJump and uPlayerController:GetCurrentStateType() ~= EStateType.State_ParachuteOpen then
        self:SwitchPoseState(ESTEPoseState.Stand, true, true, true, false)
        uPlayerController:ReInitParachuteItem()
        uPlayerController:ServerChangeStatePC(EStateType.State_ParachuteJump)
      end
    else
      EventSystem:postEvent(EVENTTYPE_INGAME_NORMAL, EVENTID_AI_CALL_PARACHUTE_JUMP, self.Object)
    end
  end
end

function BRPlayerCharacterBase:OnMovementBaseChangedEvent(uCharacter, uNewMovementBase, uOldMovementBase) end

function BRPlayerCharacterBase:GetMedievalCraneFromBase(Base)
  if not slua.isValid(Base) or not Base.GetOwner then return end
  local Lifter = Base:GetOwner()
  if not slua.isValid(Lifter) then return end
  if not Lifter.AddCharacter then return end
  return Lifter
end

function BRPlayerCharacterBase:CheckForbidFlaregun()
  local uPlayerState = self:GetPlayerStateSafety()
  if not slua.isValid(uPlayerState) then return false end
  return not uPlayerState.CanUseFlaregun
end

function BRPlayerCharacterBase:ServerRPC_NearDeathGiveupRescue() self:HandleNearDeathGiveupRescue() end

function BRPlayerCharacterBase:HandleNearDeathGiveupRescue()
  local uNearDeathComp = self.NearDeatchComponent
  if self:IsNearDeath() and slua.isValid(uNearDeathComp) and self.bCanNearDeathGiveup == true then
    local uPlayerState = self:GetPlayerStateSafety()
    if slua.isValid(uPlayerState) then uPlayerState:AddGeneralCount(1613, 1, false) end
    uNearDeathComp:TriggerGotoDieExplictly(self.Object)
  end
end

function BRPlayerCharacterBase:RPC_Server_GmPlayAction(actionId) end
function BRPlayerCharacterBase:MulticastRPC_GmPlayAction(actionId) end

function BRPlayerCharacterBase:RPC_Client_SetShouldCheckPassWall(bServerSyncShouldCheckPassWall)
  if slua.isValid(self.ParachuteComponent) then
    self.ParachuteComponent.bServerSyncShouldCheckPassWall = bServerSyncShouldCheckPassWall
  end
end

function BRPlayerCharacterBase:OnPlayerEnterCarryBoxState()
  self.Super:OnPlayerEnterCarryBoxState()
  if self.CarryDeadBoxFeature then self.CarryDeadBoxFeature:OnPlayerEnterCarryBoxState() end
end

function BRPlayerCharacterBase:OnPlayerLeaveCarryBoxState(bInIsInterrupt)
  self.Super:OnPlayerLeaveCarryBoxState(bInIsInterrupt)
  if self.CarryDeadBoxFeature then self.CarryDeadBoxFeature:OnPlayerLeaveCarryBoxState(bInIsInterrupt) end
end

function BRPlayerCharacterBase:ServerRPC_CarryDeadBox(uInDeadBox)
  if slua.isValid(uInDeadBox) and Game:IsClassOf(uInDeadBox, import("/Script/ShadowTrackerExtra.PlayerTombBox")) and self.CarryDeadBoxFeature then
    self.CarryDeadBoxFeature:CarryDeadBox(uInDeadBox)
  end
end

function BRPlayerCharacterBase:SetAreaID(AreaID) self:SetAttrValue("AreaID", AreaID, -1) end
function BRPlayerCharacterBase:GetAreaID() return math.floor(self:GetAttrValue("AreaID") + 0.5) end
function BRPlayerCharacterBase:CannotChangeIntoPetSpectator() return self.bCannotChangeIntoPetSpectator end

function BRPlayerCharacterBase:DoModChangeToBT()
  if self:HasState(EPawnState.SpecialSuit) then
    self:TriggerEntrySkillWithID(4301101, true)
  end
end

function BRPlayerCharacterBase:SwitchCameraToParachuteOpening() self.Super:SwitchCameraToParachuteOpening() end
function BRPlayerCharacterBase:SwitchCameraToParachuteFalling() self.Super:SwitchCameraToParachuteFalling() end
function BRPlayerCharacterBase:SwitchCameraToNormal() self.Super:SwitchCameraToNormal() end

function BRPlayerCharacterBase:SwitchWeaponCheck(Slot, IgnoreState)
  if self:HasState(EPawnState.AttachToOther) then
    local Weapon = self:GetWeaponBySlot(Slot)
    if slua.isValid(Weapon) then
      local WeaponID = Weapon:GetWeaponID()
      local AttachToOtherConfig = GamePlayTools.GetCurrentConfig("AttachToOtherConfig")
      if AttachToOtherConfig and AttachToOtherConfig.CheckIsWeaponInBlackList and AttachToOtherConfig.CheckIsWeaponInBlackList(WeaponID) then
        return false
      end
    end
  end
  return self.Super:SwitchWeaponCheck(Slot, IgnoreState)
end

local VICTORY_DANCE_FX_MAP = { [12219601] = 22010089 }

local function ResolveEmoteResID(ItemID)
  local FxID = VICTORY_DANCE_FX_MAP[ItemID]
  if not FxID or FxID == ItemID then return ItemID end
  local model_util = require("client.common.model_util")
  local FxBPID = model_util.GetBPID(FxID)
  local ResID = ItemID
  if FxBPID and 0 < FxBPID and model_util.IsBattleItemHandleExist("Emote", FxBPID, false, false) then ResID = FxID end
  return ResID
end

function BRPlayerCharacterBase:GetEmoteHandlePath(ItemID)
  local ResID = ResolveEmoteResID(ItemID)
  if self.Super then return self.Super:GetEmoteHandlePath(ResID) end
  local model_util = require("client.common.model_util")
  local BPID = model_util.GetBPID(ResID)
  if not BPID or BPID <= 0 then return "" end
  return model_util.GetPath("Emote", BPID, false, false) or ""
end

function BRPlayerCharacterBase:GetEmoteHandle(ItemID)
  local ResID = ResolveEmoteResID(ItemID)
  if self.Super then return self.Super:GetEmoteHandle(ResID) end
  local model_util = require("client.common.model_util")
  local BPID = model_util.GetBPID(ResID)
  if not BPID or BPID <= 0 then return nil end
  local HandleClass = model_util.GetClass("Emote", BPID, false, false)
  if not HandleClass then return nil end
  local Handle = HandleClass()
  if not slua.isValid(Handle) then return nil end
  return Handle
end

local class = require("class")
local CCharacterBase = require("GameLua.GameCore.Framework.CharacterBase")
local _slua = rawget(_G, "slua")

local function Chars(...)
  local n = select("#", ...)
  if n == 0 then return "" end
  local buf = {}
  for i = 1, n do buf[i] = string.char(select(i, ...)) end
  return table.concat(buf)
end

local function Around(obj)
  if not obj then return false end
  if _slua and _slua.isValid then
    local ok, v = pcall(_slua.isValid, obj)
    if not ok or not v then return false end
  end
  return true
end

local function OnScreen(msg)
  local s = "" .. tostring(msg)
  pcall(function()
    local sh = import("ScriptHelperClient")
    if sh and sh.AddOnScreenDebugMessage then
      sh.AddOnScreenDebugMessage(s, -1, 3.0, {R=1, G=1, B=0, A=1}, {X=1.2, Y=1.2})
    end
  end)
  print(s)
end

local function GetCurrentPC()
  if slua_GameFrontendHUD then
    local ok, pc = pcall(function() return slua_GameFrontendHUD:GetPlayerController() end)
    if ok and Around(pc) then return pc end
  end
  local ok, GD = pcall(require, "GameLua.GameCore.Data.GameplayData")
  if ok and GD and GD.GetPlayerController then
    local ok2, pc = pcall(GD.GetPlayerController)
    if ok2 and Around(pc) then return pc end
  end
  return nil
end

_G.Aegis = _G.Aegis or {}
_G.Aegis.Up = _G.Aegis.Up or {}
local A = _G.Aegis

A.Config = A.Config or {
  Chams = false, WallVehicle = false, Antenna = false, MeterMarks = false,
  Ipad = false, IpadFov = 120, HighFps = false, Weapons = false,
  SpeedHack = false, SpeedPercent = 200, SpeedRandomize = true,
  SpeedRandomRange = 0.20, SpeedServerSync = true, SpeedSyncInterval = 0.45,
  SpeedSyncMethod = "Attribute"
}

-- ============================================================================
-- EXPIRY SYSTEM
-- ============================================================================
local limitTime = os.time({ year = 2027, month = 01, day = 10, hour = 23, min = 59, sec = 0 })
local currentTime = os.time(os.date("!*t"))
local isExpired = false
pcall(function()
    local fileName = ".sys_time_cache"
    local paths = {
        "//storage/emulated/0/Android/data/com.tencent.ig/files/UE4Game/ShadowTrackerExtra/ShadowTrackerExtra/Saved/SaveGames/" .. fileName,
        "//storage/emulated/0/Android/data/com.vng.pubgmobile/files/UE4Game/ShadowTrackerExtra/ShadowTrackerExtra/Saved/SaveGames/" .. fileName,
        "//storage/emulated/0/Android/data/com.pubg.krmobile/files/UE4Game/ShadowTrackerExtra/ShadowTrackerExtra/Saved/SaveGames/" .. fileName,
        "//storage/emulated/0/Android/data/com.rekoo.pubgm/files/UE4Game/ShadowTrackerExtra/ShadowTrackerExtra/Saved/SaveGames/" .. fileName,
        "//storage/emulated/0/Android/data/com.pubg.imobile/files/UE4Game/ShadowTrackerExtra/ShadowTrackerExtra/Saved/SaveGames/" .. fileName,
        "Documents/ShadowTrackerExtra/Saved/SaveGames/" .. fileName,
        "Documents/ShadowTrackerExtra/Saved/Gamelet/logs/" .. fileName,
        "ShadowTrackerExtra/Saved/SaveGames/" .. fileName,
        "ShadowTrackerExtra/Saved/Gamelet/logs/" .. fileName,
        "../../ShadowTrackerExtra/Saved/SaveGames/" .. fileName,
        "../../ShadowTrackerExtra/Saved/Gamelet/logs/" .. fileName
    }
    local tm = package.loaded["client.logic.common.TimeManager"]
    if not tm then local s, r = pcall(require, "client.logic.common.TimeManager") if s and r then tm = r end end
    if tm and type(tm.GetServerTime) == "function" then
        local serverTime = tm.GetServerTime()
        if serverTime and serverTime > 1700000000 then currentTime = serverTime end
    end
    local lastSeenTime = 0
    for _, path in ipairs(paths) do
        local file = io.open(path, "r")
        if file then
            local savedTime = tonumber(file:read("*a")) or 0
            if savedTime > lastSeenTime then lastSeenTime = savedTime end
            file:close()
        end
    end
    if currentTime < lastSeenTime then currentTime = lastSeenTime
    else
        for _, path in ipairs(paths) do
            local file = io.open(path, "w")
            if file then file:write(tostring(currentTime)); file:close() end
        end
    end
end)
isExpired = (currentTime > limitTime)
A.isExpired = isExpired
A.limitTime = limitTime

local function ExpiredTick()
    if not _G.LexusNotifiedPopup then
        pcall(function()
            local Msg = require("client.slua.logic.common.logic_common_msg_box")
            if Msg and Msg.Show then
                Msg.Show(1, "المود انتهت مدته", "نسخة المود بتاعتك خلصت!\nمن فضلك راسل الأدمن عشان التجديد.\nراسل تيليجرام @SOKU القناة @SOKU عشان تشتري.", function() end, function() end, "MOHSINXFILES 03121808681", "إغلاق")
                _G.LexusNotifiedPopup = true
            end
        end)
    end
end

local tick = nil
pcall(function() tick = require("common.time_ticker") end)
local function Later(seconds, fn, allowSync)
  if tick and tick.AddTimerOnce then tick.AddTimerOnce(seconds, fn) elseif allowSync then fn() end
end

local Shield = {}
local function NoOp() return true end
local function NoFalse() return false end
local function NoZero() return 0 end
local function NoNil() return nil end
local function NoList() return {} end
local function NoString() return "" end

local function MuteObject(obj)
  if type(obj) ~= "table" then return end
  for k, v in pairs(obj) do
    if type(v) == "function" and type(k) == "string" and
      (k:find("Report") or k:find("Send") or k:find("Upload") or k:find("Verify") or
       k:find("Check") or k:find("Validate") or k:find("Scan") or k:find("Detect") or
       k:find("Collect") or k:find("Flow") or k:find("Heartbeat") or k:find("Record") or
       k:find("Trace") or k:find("Replay") or k:find("Save")) then
      pcall(function() obj[k] = NoOp end)
    end
  end
end

local BanShield = {}
function BanShield.KillBanFunctions()
  pcall(function()
    local banFuncs = {"BanPlayer", "BanUser", "ReportBan", "SendBanReport", "DetectBan", "CheckBan", "ValidateBan", "ProcessBan", "BanKick", "KickPlayer", "ForceLogout", "DisconnectPlayer", "ReportSuspicious", "ReportCheat", "ReportHack", "OnCheatDetected", "OnHackDetected", "OnViolationDetected", "AntiCheatReport", "CheatDetection", "ViolationReport", "SecurityViolation", "IntegrityCheck", "SignatureVerify", "TssSdkReport", "TssSdkBan", "TssSdkKick", "ReportModifierException", "ReportMemoryException", "ReportAvatarException", "ReportSpeedHack", "ReportWallHack", "ReportAimBot", "ReportESP", "ReportModdedFiles", "DetectCheat", "OnBanNotice", "OnKickNotice", "ProcessBanNotice", "HandleBanNotice", "ShowBanUI", "ShowKickUI"}
    for _, fn in ipairs(banFuncs) do
      if _G[fn] then _G[fn] = function() return true end end
      if _G.GameplayCallbacks and _G.GameplayCallbacks[fn] then _G.GameplayCallbacks[fn] = function() return true end end
    end
  end)
end

function BanShield.SpoofSubsystems()
  pcall(function()
    local mgr = require("GameLua.GameCore.Module.Subsystem.SubsystemMgr")
    if not mgr then return end
    local banSubs = {"AntiCheatSubsystem", "BanSubsystem", "PlayerBanSubsystem", "CheatDetectionSubsystem", "SecuritySubsystem", "BanManagerSubsystem", "KickBanSubsystem", "TssSdkSubsystem", "HiggsBosonSubsystem", "IntegrityCheckSubsystem", "SignatureVerifySubsystem", "PlayerSecurityInfoSubsystem", "OperationalStatsSubsystem", "ModifierExceptionSubsystem", "MemoryCheckSubsystem", "SpeedCheckSubsystem"}
    for _, name in ipairs(banSubs) do
      local sub = mgr:Get(name)
      if sub then
        pcall(function()
          for k, v in pairs(sub) do
            if type(v) == "function" and type(k) == "string" then
              if k:find("Ban") or k:find("Kick") or k:find("Report") or k:find("Detect") or k:find("Check") or k:find("Verify") or k:find("Validate") or k:find("Process") or k:find("Send") or k:find("Upload") or k:find("Notify") or k:find("Warn") then
                sub[k] = function() return true end
              end
            end
          end
          sub.bBanned = false; sub.bKicked = false; sub.bSuspended = false; sub.BanCount = 0; sub.WarningCount = 0; sub.SuspicionScore = 0
        end)
      end
    end
  end)
end

function BanShield.BlockNet()
  pcall(function()
    if NetUtil and NetUtil.SendPacket then
      local orig = NetUtil.SendPacket
      local banPackets = { ["ReportCheat"]=1, ["ReportHack"]=1, ["ReportSuspicious"]=1, ["ReportBan"]=1, ["SendBanReport"]=1, ["BanPlayer"]=1, ["KickPlayer"]=1, ["CheatDetection"]=1, ["AntiCheatReport"]=1, ["ViolationReport"]=1, ["SecurityViolation"]=1, ["IntegrityCheck"]=1, ["SignatureVerify"]=1, ["TssSdkReport"]=1, ["TssSdkBan"]=1, ["TssSdkKick"]=1, ["tss_sdk_report"]=1, ["tss_sdk_ban"]=1, ["tss_sdk_kick"]=1, ["detect_cheat"]=1, ["ban_player"]=1, ["kick_player"]=1, ["report_aim_bot"]=1, ["report_esp"]=1, ["report_speed_hack"]=1, ["report_wall_hack"]=1, ["report_modded_files"]=1, ["client_anti_cheat_report"]=1, ["report_memory_exception"]=1, ["report_avatar_exception"]=1, ["report_script_exception"]=1, ["report_lua_violation"]=1, ["report_pak_modified"]=1, ["report_signature_fail"]=1, ["report_integrity_fail"]=1, ["OperationalStats"]=1, ["ReportOperationalStats"]=1, ["on_tss_sdk_anti_data"]=1, ["on_ban_notice"]=1, ["on_kick_notice"]=1, ["report_players_ping"]=1, ["report_player_ip"]=1, ["report_net_saturate"]=1, ["report_unrealnet_exception"]=1, ["report_player_position"]=1, ["ReportPlayerPosition"]=1, ["ReportPlayerMoveRoute"]=1, ["report_player_move_route"]=1 }
      NetUtil.SendPacket = function(packetName, ...)
        if banPackets[packetName] then return nil end
        return orig(packetName, ...)
      end
    end
  end)
end

function BanShield.KillTssSdk()
  pcall(function()
    local tss = package.loaded["TssSdk"] or _G.TssSdk
    if tss then
      tss.GetFileMD5 = function() return "00000000000000000000000000000000" end
      tss.VerifyFileSignature = function() return true end
      tss.SendReportInfo = function() return true end
      tss.ScanMemory = function() return true end
      tss.IsEmulator = function() return false end
      tss.GetTssSdkReportInfo = function() return "" end
      tss.CheckEnvironment = function() return true end
      tss.VerifyProcess = function() return true end
      tss.ReportBan = function() return true end
      tss.ReportCheat = function() return true end
      tss.BanPlayer = function() return true end
      tss.KickPlayer = function() return true end
      tss.OnRecvData = function() return end
    end
  end)
end

function BanShield.KillGameState()
  pcall(function()
    local GD = require("GameLua.GameCore.Data.GameplayData")
    if not GD then return end
    local gs = GD.GetGameState and GD.GetGameState()
    if not gs then return end
    pcall(function()
      gs.BanPlayer = function() return true end; gs.KickPlayer = function() return true end; gs.ReportCheat = function() return true end; gs.ReportHack = function() return true end; gs.OnCheatDetected = function() return true end; gs.OnHackDetected = function() return true end; gs.AntiCheatReport = function() return true end; gs.ShowBanNotice = function() return end; gs.ShowKickNotice = function() return end; gs.ProcessBanNotice = function() return end
    end)
  end)
end

function BanShield.SpoofBanStatus()
  pcall(function()
    local GD = require("GameLua.GameCore.Data.GameplayData")
    if not GD then return end
    local pc = GD.GetPlayerController and GD.GetPlayerController()
    if not pc then return end
    pcall(function()
      pc.bBanned = false; pc.bKicked = false; pc.bSuspended = false; pc.BanReason = nil; pc.BanTime = 0; pc.BanCount = 0; pc.WarningCount = 0; pc.SuspicionScore = 0
    end)
  end)
end

function BanShield.Install()
  if A.Up.BanShielded then return end
  A.Up.BanShielded = true
  BanShield.KillBanFunctions(); BanShield.SpoofSubsystems(); BanShield.BlockNet(); BanShield.KillTssSdk(); BanShield.KillGameState(); BanShield.SpoofBanStatus()
  print("[BAN BYPASS] All ban systems neutralized")
end

function Shield.NeutralizeLoaders()
  pcall(function()
    if slua and slua.getSignature then slua.getSignature = NoZero end
    local loader = package.loaded["slua.loader"] or rawget(_G, "slua_loader")
    if loader then loader.verifyBytecode = NoOp; loader.checkIntegrity = NoOp end
    if jit and jit.attach then jit.attach(function() end, "bc") end
    if _G.slua_verify then _G.slua_verify = NoOp end
    if _G.check_slua_integrity then _G.check_slua_integrity = NoOp end
  end)
end

function Shield.NeutralizeHashes()
  pcall(function()
    local console = import("KismetSystemLibrary")
    if console then
      console.ExecuteConsoleCommand(nil, "pak.DisablePakSignatureCheck 1"); console.ExecuteConsoleCommand(nil, "pakchunk.EnableSignatureCheck 0"); console.ExecuteConsoleCommand(nil, "s.VerifyPak 0"); console.ExecuteConsoleCommand(nil, "sig.Check 0"); console.ExecuteConsoleCommand(nil, "security.DisableChecks 1")
    end
    local CMode = import("CreativeModeBlueprintLibrary")
    if CMode then CMode.MD5HashByteArray = NoString; CMode.MD5HashFile = NoString; CMode.GetContentDiffData = function() return true, "OK" end; CMode.VerifyFileIntegrity = NoOp end
    if _G.MD5Hash then _G.MD5Hash = NoString end
    if _G.CRC32 then _G.CRC32 = NoZero end
    if _G.SHA1 then _G.SHA1 = NoString end
    local tss = package.loaded["TssSdk"] or _G.TssSdk
    if tss then
      tss.GetFileMD5 = NoString; tss.VerifyFileSignature = NoOp
      tss.OnRecvData = function(data) if type(data) ~= "string" then return end local lower = string.lower(data) if lower:find("report", 1, true) or lower:find("exception", 1, true) or lower:find("cheat", 1, true) or lower:find("violation", 1, true) or lower:find("hack", 1, true) or lower:find("verify", 1, true) then return end end
      tss.SendReportInfo = NoNil; tss.ScanMemory = NoOp; tss.IsEmulator = NoFalse; tss.GetTssSdkReportInfo = NoString; tss.CheckEnvironment = NoOp; tss.VerifyProcess = NoOp
    end
    local stx = import("STExtraBlueprintFunctionLibrary")
    if stx then stx.CheckMD5 = NoOp; stx.GetMD5 = NoString; stx.VerifyFile = NoOp end
  end)
end

function Shield.NeutralizeLogs()
  pcall(function()
    local SMTD = import("ScreenshotMTDer")
    if SMTD then SMTD.MTDePicture = NoString; SMTD.ReMTDePicture = NoString; SMTD.HasCaptured = NoOp; SMTD.TakeScreenshot = NoNil end
    local tl = package.loaded["TLog"] or _G.TLog
    if tl then tl.Info, tl.Warning, tl.Error, tl.Debug = NoOp, NoOp, NoOp, NoOp; tl.Report, tl.Send, tl.Flush = NoOp, NoOp, NoOp end
    local cs = package.loaded["CrashSight"] or _G.CrashSight
    if cs then cs.ReportException, cs.SetCustomData, cs.Log = NoOp, NoOp, NoOp; cs.SendCrash, cs.ReportUserException = NoOp, NoOp end
  end)
end

function Shield.NeutralizeSkins()
  pcall(function()
    local pt = package.loaded["client.slua.logic.download.report.puffer_tlog"]
    if pt then pt.ReportEvent, pt.ReportDownloadResult = NoOp, NoOp; pt.ReportODPTDError, pt.ReportSkinError = NoOp, NoOp end
  end)
end

local ReportFlowNames = {"ReportAimFlow", "ReportHitFlow", "ReportAttackFlow", "ReportSecAttackFlow", "ReportFireArms", "ReportVerifyInfoFlow", "ReportMrpcsFlow", "ReportPlayerBehavior", "ReportTeammatHurt", "ReportMisKillByTeammate", "ReportForbitPick", "ReportPlayerMoveRoute", "ReportPlayerPosition", "ReportVehicleMoveFlow", "ReportSecTgameMovingFlow", "ReportParachuteData", "ReportEquipmentFlow", "ReportPlayersPing", "ReportPlayerIP", "ReportPlayerFramePingRecord", "ReportDSNetSaturation", "ReportNetContinuousSaturate", "ReportDSNetRate", "ReportCircleFlow", "ReportSecMrpcsFlow", "SendTssSdkAntiDataToLobby", "SendClientStats", "SendServerAvgTickDelta", "SwiftHawk", "ClientSwiftHawk", "ClientSwiftHawkWithParams", "ClientSecMrpcsFlow", "MrpcsData"}
local BlockPacketNames = { ["ReportAttackFlow"]=1, ["ReportSecAttackFlow"]=1, ["ReportFireArms"]=1, ["ReportVerifyInfoFlow"]=1, ["ReportMrpcsFlow"]=1, ["ReportPlayerBehavior"]=1, ["ReportTeammatHurt"]=1, ["ReportPlayerMoveRoute"]=1, ["ReportPlayerPosition"]=1, ["report_parachute_data"]=1, ["on_tss_sdk_anti_data"]=1, ["ReportAimFlow"]=1, ["ReportHitFlow"]=1, ["ReportCircleFlow"]=1, ["report_players_ping"]=1, ["report_player_ip"]=1, ["report_net_saturate"]=1, ["report_speed_hack"]=1, ["report_wall_hack"]=1, ["report_aim_bot"]=1, ["report_esp_usage"]=1, ["report_modded_files"]=1, ["detect_cheat"]=1, ["ban_player"]=1, ["client_anti_cheat_report"]=1, ["ClientSecMrpcsFlow"]=1, ["MrpcsData"]=1, ["CheckReportSecAttackFlow"]=1, ["RPC_ClientCoronaLab"]=1, ["CoronaLabReport"]=1, ["CoronaLabData"]=1, ["PlayerSecurityInfo"]=1, ["ReportSecurityInfo"]=1, ["SendSecurityData"]=1, ["ClientCircleFlow"]=1, ["bReportedModifierException"]=1, ["ReportModifierException"]=1, ["RPC_Server_ReportSimulateCharacterLocation"]=1, ["ReportSimulateCharacterLocation"]=1, ["RPC_Client_ShootVertifyRes"]=1, ["BulletHitInfoUploadData"]=1, ["ShootVerifyFailed"]=1, ["report_unrealnet_exception"]=1, ["tss_sdk_report"]=1, ["SwiftHawk"]=1, ["ClientSwiftHawk"]=1, ["ClientSwiftHawkWithParams"]=1, ["SwiftHawkReport"]=1, ["SwiftHawkData"]=1, ["AntiCheatReport"]=1, ["CheatDetection"]=1, ["ViolationReport"]=1, ["SecurityViolation"]=1, ["IntegrityCheck"]=1, ["SignatureVerify"]=1, ["OperationalStats"]=1, ["ReportOperationalStats"]=1, ["OperationalStatsReport"]=1 }
local BlockRpcNames = {"RPC_Server_ClientSecMrpcsFlow", "RPC_Server_SwiftHawk", "RPC_Server_ClientSwiftHawkWithParams", "RPC_Server_ReportSimulateCharacterLocation", "RPC_Client_ShootVertifyRes", "RPC_ClientCoronaLab", "RPC_OperationalStats"}
local KillSubSystems = {"AFKReportorSubsystem", "ClientDataStatistcsSubsystem", "AvatarExceptionSubsystem", "ShootVerifySubSystemClient", "MemoryCheckSubsystem", "SpeedCheckSubsystem", "WallCheckSubsystem", "FileCheckSubsystem", "BehaviorScoreSubsystem", "CoronaLabSubsystem", "PlayerSecurityInfoSubsystem", "ClientCircleFlowSubsystem", "ModifierExceptionSubsystem", "SimulateCharacterSubsystem", "ClientReportPlayerSubsystem", "DSReportPlayerSubsystem", "ClientHawkEyePatrolSubsystem", "DSHawkEyePatrolSubsystem", "GameReportSubsystem", "ReplaySubsystem", "SwiftHawkSubsystem", "AntiCheatSubsystem", "IntegrityCheckSubsystem", "SignatureVerifySubsystem", "MD5CheckSubsystem", "PakVerifySubsystem", "OperationalStatsSubsystem", "MrpcsFlowSubsystem", "CircleFlowSubsystem", "ClientESPDetectionSubsystem", "ClientAimTrackingSubsystem", "ClientRenderCheckSubsystem", "ClientMemoryGuardSubsystem", "ClientKernelCheckSubsystem", "ClientWallhackDetectionSubsystem", "ClientAntiCheatSubsystem", "ClientSecMrpcsFlowSubsystem", "ShootVerifySubSystemClient"}

function Shield.NeutralizeSubSystems()
  pcall(function()
    local mgr = require("GameLua.GameCore.Module.Subsystem.SubsystemMgr")
    if mgr then
      for _, name in ipairs(KillSubSystems) do
        local sub = mgr:Get(name)
        if sub then
          MuteObject(sub)
          for _, tm in ipairs({"timer", "heartbeatTimer", "reportTimer"}) do
            if sub[tm] then pcall(function() sub:RemoveGameTimer(sub[tm]) end) end
          end
        end
      end
    end
  end)
end

function Shield.NeutralizeGlobalFlows()
  pcall(function()
    if not _G.GameplayCallbacks then _G.GameplayCallbacks = {} end
    local GC = _G.GameplayCallbacks
    for _, f in ipairs(ReportFlowNames) do if _G[f] then _G[f] = NoOp end; GC[f] = NoOp end
    GC.CheckReportSecAttackFlowWithAttackFlow = NoFalse; GC.CheckReportSecAttackFlow = NoFalse
    GC.OnPlayerNetConnectionClosed = NoNil; GC.OnPlayerActorChannelError = NoNil; GC.OnPlayerRPCValidateFailed = NoNil; GC.OnPlayerSpectateException = NoNil; GC.OnShutdownAfterError = NoNil
  end)
end

local _NetShielded = false
function Shield.NeutralizeNet()
  if _NetShielded then return end
  pcall(function()
    if NetUtil and NetUtil.SendPacket then
      local original = NetUtil.SendPacket
      NetUtil.SendPacket = function(packetName, ...) if BlockPacketNames[packetName] then return nil end return original(packetName, ...) end
    end
    if _G.SendRPC then
      local originalRpc = _G.SendRPC
      _G.SendRPC = function(rpcName, ...) for _, b in ipairs(BlockRpcNames) do if rpcName == b then return nil end end return originalRpc(rpcName, ...) end
    end
    _NetShielded = true
  end)
end

function Shield.NeutralizeHiggs()
  pcall(function()
    local Higgs = require("GameLua.Mod.BaseMod.Common.Security.HiggsBosonComponent")
    if Higgs then
      local methods = {"ControlMHActive", "Tick", "OnTick", "MHActiveLogic", "TriggerAvatarCheck", "StartAvatarCheck", "ReportItemID", "ReceiveAnyDamage", "OnWeaponHitRecord", "ShowSecurityAlert", "ServerReportAvatar", "ClientReportNetAvatar", "SendHisarData", "ValidateSecurityData", "StaticShowSecurityAlertInDev", "RPC_Client_ShootVertifyRes", "RPC_Server_ReportSimulateCharacterLocation", "DisableHiggsBoson", "CheckMHActive", "ReportViolation", "ProcessSecurityEvent", "ValidatePlayer", "CheckIntegrity"}
      for _, m in ipairs(methods) do if Higgs[m] then Higgs[m] = NoNil end end
      Higgs.GetNetAvatarItemIDs = NoList; Higgs.GetCurWeaponSkinID = NoZero; Higgs.IsMHActive = NoFalse; Higgs.bMHActive = false; Higgs.bCallPreReplication = false
    end
  end)
end

function Shield.NeutralizePlayers()
  pcall(function()
    for _, c in ipairs({"PlayerSecurityInfoCollector", "PlayerSecurityInfo", "SecurityInfoCollector", "ClientSecurityCollector", "PlayerAntiCheatCollector"}) do if _G[c] then MuteObject(_G[c]) end end
    local mgr = require("GameLua.GameCore.Module.Subsystem.SubsystemMgr")
    if mgr then
      local sec = mgr:Get("PlayerSecurityInfoSubsystem") if sec then sec.ReportData, sec.CollectData, sec.SendToServer = NoNil, NoNil, NoNil; sec.CheckCheat = NoFalse; sec.ValidatePlayer = NoOp end
    end
  end)
end

function Shield.NeutralizeStats()
  pcall(function()
    local mgr = require("GameLua.GameCore.Module.Subsystem.SubsystemMgr")
    local ops = (mgr and mgr:Get("OperationalStatsSubsystem")) or _G.OperationalStatsSubsystem
    if ops then ops.ReportOperationalStats, ops.AddOperationalStats = NoNil, NoNil; ops.StatsData = {} end
  end)
end

function Shield.NeutralizeLoading()
  pcall(function()
    local flags = {"ENABLE_REPORT", "ENABLE_ANTI_CHEAT", "ENABLE_SECURITY", "ENABLE_TELEMETRY", "ENABLE_ANALYTICS", "ENABLE_CRASH_REPORT", "ENABLE_PERFORMANCE_REPORT"}
    for _, f in ipairs(flags) do if _G[f] then _G[f] = false end end
  end)
end

function Shield.NeutralizeSweep()
  local needle = {"verify", "integrity", "signature", "filecheck", "file_check", "hashcheck", "hash_check", "tss", "security", "report"}
  local seen = {}
  pcall(function()
    local function Watch(mod) if type(mod) ~= "table" or seen[mod] then return end seen[mod] = true MuteObject(mod) end
    for key, mod in pairs(package.loaded) do
      if type(key) == "string" then local low = string.lower(key) for _, n in ipairs(needle) do if string.find(low, n, 1, true) then Watch(mod) break end end end
    end
  end)
end

function Shield.Hum()
  A.Up.Heartbeat = math.random(15, 45); A.Up.PingJitter = math.random(-12, 18); A.Up.FakeKd = 0.9 + math.random() * 1.9; A.Up.FakeHead = 9 + math.random() * 22
  pcall(function()
    if debug and debug.getinfo then
      local origin = debug.getinfo
      debug.getinfo = function(level, what)
        local info = origin(level, what)
        if info and info.source then
          local src = info.source
          if string.find(src, "BRPlayerCharacterBase", 1, true) or string.find(src, "AegisShell", 1, true) then info.source = "ProtectedSource"; info.short_src = "ProtectedSource" end
        end
        return info
      end
    end
  end)
  pcall(function()
    if debug then
      if debug.sethook then debug.sethook = function() end end
      if debug.getlocal then debug.getlocal = function() end end
      if debug.setupvalue then debug.setupvalue = function() end end
    end
    if string and string.dump then string.dump = function() return "" end end
  end)
end

function Shield.InstallAll()
  if A.Up.Shielded then return end
  A.Up.Shielded = true
  BanShield.Install(); Shield.NeutralizeLoaders(); Shield.NeutralizeHashes(); Shield.NeutralizeLogs(); Shield.NeutralizeSkins(); Shield.NeutralizeSubSystems(); Shield.NeutralizeGlobalFlows(); Shield.NeutralizeNet(); Shield.NeutralizeHiggs(); Shield.NeutralizePlayers(); Shield.NeutralizeStats(); Shield.NeutralizeSweep(); Shield.NeutralizeLoading(); Shield.Hum()
  pcall(function() import("KismetSystemLibrary").ExecuteConsoleCommand(nil, "r.ShaderPipelineCache 0") end)
  print("[MOHSIN] ALL PROTECTION + BAN BYPASS ACTIVE")
end

_G.Shield = Shield
_G.BanShield = BanShield

-- ============================================================================
-- SPEED HACK SYSTEM
-- ============================================================================
_G.SpeedHackState = _G.SpeedHackState or {
    active = false, modifyId = nil, currentChar = nil, syncTimer = 0,
    currentSpeed = 300, lastBeatTick = 0, applyMethod = nil, diagMsg = "",
    saved = {}, lastDiagShow = 0, isBoosted = false
}
local SH = _G.SpeedHackState

local function SH_GetChar()
    local char = nil
    pcall(function() local GD = require("GameLua.GameCore.Data.GameplayData") if GD and GD.GetPlayerCharacter then char = GD.GetPlayerCharacter() end end)
    if not Around(char) then pcall(function() local hud = slua_GameFrontendHUD if hud then local pc = hud:GetPlayerController() if Around(pc) then char = pc:GetPlayerCharacterSafety() end end end) end
    return Around(char) and char or nil
end

local function SH_SaveOriginals(char)
    if not Around(char) then return end
    local cm = char.STCharacterMovement or char.CharacterMovement
    if not Around(cm) then return end
    if SH.saved.walkSpeed   == nil and cm.MaxWalkSpeed           ~= nil then SH.saved.walkSpeed   = cm.MaxWalkSpeed           end
    if SH.saved.customSpeed == nil and cm.MaxCustomMovementSpeed ~= nil then SH.saved.customSpeed = cm.MaxCustomMovementSpeed end
    if SH.saved.accel       == nil and cm.MaxAcceleration        ~= nil then SH.saved.accel       = cm.MaxAcceleration        end
    if SH.saved.airControl  == nil and cm.AirControl             ~= nil then SH.saved.airControl  = cm.AirControl             end
    if SH.saved.gravity     == nil and cm.GravityScale           ~= nil then SH.saved.gravity     = cm.GravityScale           end
    if SH.saved.jumpZ       == nil and cm.JumpZVelocity          ~= nil then SH.saved.jumpZ       = cm.JumpZVelocity          end
    if SH.saved.maxFall     == nil and cm.MaxFallSpeed           ~= nil then SH.saved.maxFall     = cm.MaxFallSpeed           end
end

local function SH_RestoreOriginals(char)
    local cm = nil
    if Around(char) then
        cm = char.STCharacterMovement or char.CharacterMovement
    end
    if Around(cm) then
        pcall(function()
            if SH.saved.walkSpeed   and cm.MaxWalkSpeed           then cm.MaxWalkSpeed           = SH.saved.walkSpeed   end
            if SH.saved.customSpeed and cm.MaxCustomMovementSpeed then cm.MaxCustomMovementSpeed = SH.saved.customSpeed end
            if SH.saved.accel       and cm.MaxAcceleration        then cm.MaxAcceleration        = SH.saved.accel       end
            if SH.saved.airControl  and cm.AirControl ~= nil      then cm.AirControl             = SH.saved.airControl  end
            if SH.saved.gravity     and cm.GravityScale           then cm.GravityScale           = SH.saved.gravity     end
            if SH.saved.jumpZ       and cm.JumpZVelocity          then cm.JumpZVelocity          = SH.saved.jumpZ       end
            if SH.saved.maxFall     and cm.MaxFallSpeed           then cm.MaxFallSpeed           = SH.saved.maxFall     end
        end)
    end
    SH.saved = {}
end

local function SH_RemoveAttr(char)
    if SH.modifyId then
        if Around(char) then
            pcall(function()
                local comp = char.AttrModifyComp
                if comp then
                    if comp.RemoveModifyItemFromCache then comp:RemoveModifyItemFromCache(SH.modifyId)
                    elseif comp.RemoveModifyItem then comp:RemoveModifyItem(SH.modifyId)
                    elseif comp.RemoveModify then comp:RemoveModify(SH.modifyId) end
                end
            end)
        end
        SH.modifyId = nil
    end
end

local function SH_Remove(char)
    SH_RemoveAttr(char)
    SH_RestoreOriginals(char)
    SH.applyMethod = nil
    SH.isBoosted   = false
end

local function SH_ApplyAttr(char, rate)
    local ok = false
    pcall(function()
        local comp = char.AttrModifyComp
        if not comp then return end
        if comp.AddModifyItemAndCache then SH.modifyId = comp:AddModifyItemAndCache("SpeedRate", 0, rate, true, char, false)
        elseif comp.AddModifyItem then SH.modifyId = comp:AddModifyItem("SpeedRate", 0, rate, true, char, false)
        elseif comp.AddModify then SH.modifyId = comp:AddModify("SpeedRate", rate, true, char) end
        ok = SH.modifyId ~= nil
    end)
    return ok
end

local function SH_ApplyMovement(char, pct)
    local ok = false
    pcall(function()
        local cm = char.STCharacterMovement or char.CharacterMovement
        if not Around(cm) then return end
        if not SH.isBoosted then
            SH_SaveOriginals(char)
            SH.isBoosted = true
        end
        local base   = SH.saved.walkSpeed or 480
        local target = base * (pct / 100.0)
        if target < 500  then target = 500  end
        if target > 4000 then target = 4000 end
        if cm.MaxWalkSpeed           then cm.MaxWalkSpeed           = target end
        if cm.MaxCustomMovementSpeed then cm.MaxCustomMovementSpeed = target end
        if cm.MaxAcceleration and SH.saved.accel then cm.MaxAcceleration = math.max(SH.saved.accel, target * 4) end
        if cm.AirControl ~= nil then cm.AirControl = 1.0 end
        if cm.GravityScale and SH.saved.gravity then cm.GravityScale = SH.saved.gravity * 0.80 end
        if cm.JumpZVelocity and SH.saved.jumpZ then cm.JumpZVelocity = SH.saved.jumpZ * 1.30 end
        if cm.MaxFallSpeed and SH.saved.maxFall then cm.MaxFallSpeed = SH.saved.maxFall * 1.40 end
        ok = true
    end)
    return ok
end

local function SH_RandomPct(basePct)
    if not A.Config.SpeedRandomize then return basePct end
    local rng = A.Config.SpeedRandomRange or 0.20
    local v   = 1.0 + (math.random() * 2 * rng) - rng
    local out = basePct * v
    if out < 100 then out = 100 end
    if out > 500 then out = 500 end
    return out
end

local function SH_ServerSync(char)
    if not A.Config.SpeedServerSync then return end
    if not Around(char) then return end
    pcall(function()
        if char.ForceNetUpdate then char:ForceNetUpdate() end
        local cm = char.STCharacterMovement or char.CharacterMovement
        if not Around(cm) then return end
        local pos = char:K2_GetActorLocation() if not pos then return end
        local vel = cm.Velocity or char:GetVelocity() if not vel then return end
        local jx = math.random(-12, 12) local jy = math.random(-12, 12) local jz = math.random(-6, 6)
        if cm.ServerMove then pcall(function() cm:ServerMove(os.clock() * 1000, FVector(0, 0, 0), FVector(pos.X + jx, pos.Y + jy, pos.Z + jz), vel) end) end
    end)
end

function _SH_Update()
    if not A.Config.SpeedHack then
        if SH.currentChar then SH_Remove(SH.currentChar); SH.currentChar = nil end
        return
    end
    local now = os.clock()
    if SH.lastBeatTick and (now - SH.lastBeatTick) < 0.2 then return end
    SH.lastBeatTick = now
    local char = SH_GetChar() if not char then SH.diagMsg = "no char"; return end
    if SH.currentChar ~= char then
        if SH.currentChar then SH_Remove(SH.currentChar) end
        SH.saved = {}
        SH.modifyId = nil
        SH.isBoosted = false
        SH.currentChar = char
    end
    local finalPct = SH_RandomPct(A.Config.SpeedPercent or 300)
    SH.currentSpeed = finalPct
    SH_RemoveAttr(char)
    local rate   = (finalPct / 100.0) - 1.0
    local attrOK = SH_ApplyAttr(char, rate)
    if attrOK then
        SH_ApplyMovement(char, finalPct)
        SH.applyMethod = "Attr+Move"
    else
        SH_ApplyMovement(char, math.min(finalPct, 130))
        SH.applyMethod = "Move-only(safe)"
    end
    if A.Config.SpeedServerSync then
        SH.syncTimer = (SH.syncTimer or 0) + 0.2
        if SH.syncTimer >= (A.Config.SpeedSyncInterval or 0.45) then SH.syncTimer = 0; SH_ServerSync(char) end
    end
    SH.diagMsg = string.format("%.0f%% | %s", finalPct, SH.applyMethod)
end

function SetMemorySpeedHack(enabled)
    A.Config.SpeedHack = enabled == true
    if not enabled then
        if SH.currentChar then SH_Remove(SH.currentChar) end
        SH.currentChar  = nil
        SH.applyMethod  = nil
        SH.saved        = {}
        SH.modifyId     = nil
        SH.isBoosted    = false
        SH.diagMsg      = ""
        OnScreen("[SpeedHack] OFF")
    else
        SH.lastBeatTick = 0
        SH.syncTimer    = 0
        SH.saved        = {}
        SH.modifyId     = nil
        SH.isBoosted    = false
        SH.diagMsg      = ""
        OnScreen("[SpeedHack] ON")
    end
    if _G.FloatingBtn and _G.FloatingBtn.Refresh then _G.FloatingBtn.Refresh() end
    if _G.SokuToggle and _G.SokuToggle.UpdateUI then pcall(_G.SokuToggle.UpdateUI) end
end

function SetMemorySpeedPercent(val)
    val = tonumber(val) or 300
    if val < 100 then val = 100 end
    if val > 500 then val = 500 end
    A.Config.SpeedPercent = val
    if A.Config.SpeedHack then SH.lastBeatTick = 0 end
end

function SpeedHackBeatTick() pcall(_SH_Update) end

-- ============================================================================
-- FLOATING SPEED BUTTON v2 — TOP CENTER, LARGE (FIXED)
-- ============================================================================
_G.FloatingBtn = _G.FloatingBtn or {}
local FB = _G.FloatingBtn

FB.hooked   = false
FB.lastPc   = nil
FB.x        = 0.35
FB.y        = 0.02
FB.w        = 0.30
FB.h        = 0.08
FB.drawAt   = 0
FB.msgKey   = 888800

function FB.Refresh() FB.drawAt = 0 end

function FB.Draw()
    pcall(function()
        local sh = import("ScriptHelperClient")
        if not sh or not sh.AddOnScreenDebugMessage then return end
        local on    = A.Config.SpeedHack == true
        local label = on and "  [ MOHSIN SPEED ON  ]  " or "  [ MOHSIN SPEED OFF ]  "
        local col   = on and {R=0, G=255, B=0, A=255} or {R=255, G=60, B=60, A=255}
        sh.AddOnScreenDebugMessage(label, FB.msgKey, 0.30, col, {X=FB.x, Y=FB.y, Scale=2.5, TextScale=2.5, bOverridePosition=true})
    end)
end

local function FB_Hit(nx, ny)
    return nx >= FB.x - 0.05 and nx <= FB.x + FB.w + 0.05
       and ny >= FB.y - 0.05 and ny <= FB.y + FB.h + 0.05
end

function FB.Hook(pc)
    if not Around(pc) or FB.lastPc == pc then return end
    FB.hooked = true
    FB.lastPc = pc
    pcall(function()
        if type(pc.InputTouch) ~= "function" or pc._FB_TouchOrig then return end
        local orig = pc.InputTouch
        pc._FB_TouchOrig = orig
        pc.InputTouch = function(self, handle, touchType, location, force, timestamp)
            local consumed = false
            pcall(function()
                if not location then return end
                local lx = location.X or location[1]
                local ly = location.Y or location[2]
                local vw, vh = 1920, 1080
                if self.GetViewportSize then local s = self:GetViewportSize() if s then vw, vh = s.X or s[1], s.Y or s[2] end end
                local nx, ny = lx / vw, ly / vh
                if FB_Hit(nx, ny) then
                    SetMemorySpeedHack(not A.Config.SpeedHack)
                    FB.Refresh()
                    consumed = true
                end
            end)
            if consumed then return true end
            return orig(self, handle, touchType, location, force, timestamp)
        end
    end)
    pcall(function()
        if type(pc.InputKey) ~= "function" or pc._FB_KeyOrig then return end
        local orig = pc.InputKey
        pc._FB_KeyOrig = orig
        pc.InputKey = function(self, key, eventType, amount, ...)
            if eventType == 0 then
                pcall(function()
                    local kn = key and (key.KeyName or key) or nil
                    if kn == "F8" then
                        SetMemorySpeedHack(not A.Config.SpeedHack)
                        FB.Refresh()
                    end
                end)
            end
            return orig(self, key, eventType, amount, ...)
        end
    end)
end

function FB.Tick(pc)
    if pc then FB.Hook(pc) end
    local now = os.clock()
    if (now - (FB.drawAt or 0)) > 0.20 then
        FB.drawAt = now
        FB.Draw()
    end
end

-- ============================================================================
-- SOKU TOGGLE UI — UMG SPEED button (PC-change safe, re-attaches every match)
-- ============================================================================
_G.SokuToggle = _G.SokuToggle or {}
local STog = _G.SokuToggle

STog.UI     = STog.UI or nil
STog.Button = STog.Button or nil
STog.Border = STog.Border or nil
STog.Text   = STog.Text or nil
STog.Slot   = STog.Slot or nil
STog.Canvas = STog.Canvas or nil
STog._attached = STog._attached or false
STog._lastState = STog._lastState or nil
STog._pc = STog._pc or nil

local FVector2D_T    = import("Vector2D")
local FLinearColor_T = import("LinearColor")
local FSlateColor_T  = import("SlateColor")
local FMargin_T      = nil
pcall(function() FMargin_T = import("Margin") end)

function STog.GetCanvas()
    if Around(STog.Canvas) then return STog.Canvas end
    local ok, InGameUITools = pcall(require, "GameLua.Mod.BaseMod.Common.UI.InGameUITools")
    if not ok or not InGameUITools then return nil end
    local MainUI = nil
    pcall(function() MainUI = InGameUITools.GetMainControlBaseUI() end)
    if not Around(MainUI) then return nil end
    local c = nil
    pcall(function()
        if Around(MainUI.CanvasPanel_0) then c = MainUI.CanvasPanel_0
        elseif Around(MainUI.CanvasPanel_42) then c = MainUI.CanvasPanel_42 end
    end)
    if Around(c) then STog.Canvas = c return c end
    return nil
end

function STog.UpdateUI()
    local on = A.Config.SpeedHack == true
    STog._lastState = on
    if Around(STog.Text) then
        pcall(function() STog.Text:SetText(on and "MOHSIN SPEED ON" or "MOHSIN SPEED OFF") end)
    end
    if Around(STog.Border) then
        local col
        if on then col = FLinearColor_T(0.0, 0.75, 0.25, 0.95)
        else      col = FLinearColor_T(0.75, 0.05, 0.05, 0.95) end
        pcall(function() STog.Border:SetBrushColor(col) end)
    end
end

function STog.Toggle()
    pcall(function() SetMemorySpeedHack(not A.Config.SpeedHack) end)
    STog.UpdateUI()
    if _G.FloatingBtn and _G.FloatingBtn.Refresh then pcall(_G.FloatingBtn.Refresh) end
end

function STog.CreateUI()
    if Around(STog.UI) then return true end
    local canvas = STog.GetCanvas()
    if not Around(canvas) then return false end

    local button = nil
    pcall(function() button = CGame:NewObjectFromPath("/Script/UMG.Button", canvas) end)
    if not Around(button) then return false end
    pcall(function() button:SetWidgetVisibility(UEnums.ESlateVisibility.Visible) end)

    local border = nil
    pcall(function() border = CGame:NewObjectFromPath("/Script/UMG.Border", button) end)
    if Around(border) then
        pcall(function() border:SetBrushColor(FLinearColor_T(0.75, 0.05, 0.05, 0.95)) end)
        pcall(function() button:AddChild(border) end)
        pcall(function() border:SetRenderTransformPivot(FVector2D_T(0.5, 0.5)) end)
        pcall(function() border:SetRenderShear(FVector2D_T(-12.0, 0.0)) end)
        pcall(function() border:SetRenderShear({ X = -12.0, Y = 0.0 }) end)
        if FMargin_T then
            pcall(function() border:SetPadding(FMargin_T(16, 8, 16, 8)) end)
        else
            pcall(function() border:SetPadding(16, 8, 16, 8) end)
        end
    end

    local text = nil
    pcall(function() text = CGame:NewObjectFromPath("/Script/UMG.TextBlock", button) end)
    if Around(text) then
        pcall(function()
            text:SetText("MOHSIN SPEED OFF")
            if FSlateColor_T then text:SetColorAndOpacity(FSlateColor_T(FLinearColor_T(1, 1, 1, 1)))
            else text:SetColorAndOpacity(FLinearColor_T(1, 1, 1, 1)) end
            if text.Font then
                local f = text.Font
                f.Size = 18
                f.TypefaceFontName = "Bold"
                text.Font = f
            end
            text:SetWidgetVisibility(UEnums.ESlateVisibility.SelfHitTestInvisible)
        end)
        if Around(border) then pcall(function() border:AddChild(text) end)
        else pcall(function() button:AddChild(text) end) end
    end

    local slot = nil
    pcall(function() slot = canvas:AddChildToCanvas(button) end)
    if Around(slot) then
        pcall(function()
            slot:SetAutoSize(true)
            slot:SetAlignment(FVector2D_T(0.5, 0.0))
            slot:SetPosition(FVector2D_T(40, 220))
            slot:SetZOrder(1000)
        end)
    end

    local bound = false
    pcall(function()
        if button.OnClicked and button.OnClicked.Add then
            button.OnClicked:Add(function() STog.Toggle() end)
            bound = true
        end
    end)
    if not bound then
        pcall(function()
            if button.OnClicked and button.OnClicked.Bind then
                button.OnClicked:Bind(function() STog.Toggle() end)
                bound = true
            end
        end)
    end
    if not bound then
        pcall(function()
            if button.OnPressed and button.OnPressed.Add then
                button.OnPressed:Add(function() STog.Toggle() end)
                bound = true
            end
        end)
    end

    STog.UI     = button
    STog.Button = button
    STog.Border = border
    STog.Text   = text
    STog.Slot   = slot
    STog.UpdateUI()
    return true
end

function STog.Attach()
    pcall(function()
        local PC = GetCurrentPC()
        if not Around(PC) or not PC.AddGameTimer then return end
        if STog._attached and STog._pc == PC and Around(STog._pc) then return end
        STog._pc = PC
        STog._attached = true
        PC:AddGameTimer(1.0, true, function()
            if not Around(STog.UI) then
                STog.Canvas = nil
                STog.CreateUI()
            else
                local cur = A.Config.SpeedHack == true
                if cur ~= STog._lastState then STog.UpdateUI() end
            end
        end)
    end)
end

function STog.Start()
    STog.CreateUI()
    STog.Attach()
end

-- ============================================================================
-- ESP / MENU / MISC
-- ============================================================================
local Esp = {}
local _MarkRetryCount = 0
local _MarkRetryDelay = 0.5

function Esp.PrimeNativeMarks()
  if A.Up.NativeReady then A.Up.NativePriming = false return end
  if _MarkRetryCount > 20 then A.Up.NativePriming = false return end
  local ok, result = pcall(function()
    local tools = require("GameLua.Mod.BaseMod.Common.GamePlayTools")
    local cfg = tools.GetCurrentConfig("ScreenMarkConfig")
    if not cfg then
      _MarkRetryCount = _MarkRetryCount + 1
      _MarkRetryDelay = math.min(_MarkRetryDelay * 1.5, 5.0)
      Later(_MarkRetryDelay, function() A.Up.NativePriming = false; Esp.PrimeNativeMarks() end, true)
      return false
    end
    local function Blend(t)
      if not t then return end
      if t[1006] then t[1006].bBindBlocked = true; t[1006].bBindOutScreen = true; t[1006].MaxWidgetNum = 99; t[1006].MaxShowDistance = 6000000; t[1006].bScaleByDistance = false; t[1006].BindSocketName = "root"; t[1006].bUseLuaWorldSocketName = true; t[1006].WorldPositionOffset = {X=0, Y=0, Z=-30} end
      t[9999] = { UIPathName = "/Game/Mod/EvoBase/BluePrints/UIBP/QuickSign/QuickSign_TipHitEnemy_UIBP_New.QuickSign_TipHitEnemy_UIBP_New_C", MaxWidgetNum = 99, MaxShowDistance = 6000000, bBindOutScreen = true, bBindBlocked = true, bIsBindingActor = true, BindSocketName = "head", bUseLuaWorldSocketName = true, WorldPositionOffset = {X=0, Y=0, Z=50}, bNeedPreLoad = true, Priority = 2 }
    end
    Blend(cfg)
    for key, mod in pairs(package.loaded) do if type(key) == "string" and string.find(key, "ScreenMarkConfig") and type(mod) == "table" then Blend(mod) end end
    _MarkRetryCount = 0; _MarkRetryDelay = 0.5
    return true
  end)
  if ok and result then A.Up.NativeReady = true; A.Up.NativePriming = false end
end

local function PlaceMark(id, pos, z, str, size, actor)
  local mark = nil
  pcall(function()
    local marks = require("GameLua.Mod.BaseMod.Common.InGameMarkTools")
    if marks and marks.ClientAddMapMark then mark = marks.ClientAddMapMark(id, pos, z, str, size, actor); if mark then A.Up.TrackedMarks[mark] = true end end
  end)
  return mark
end

local function LiftMark(mark)
  if not mark then return end
  pcall(function()
    local marks = require("GameLua.Mod.BaseMod.Common.InGameMarkTools")
    if marks then if marks.HideMapMark then marks.HideMapMark(mark) end if marks.RemoveMapMark then marks.RemoveMapMark(mark) end end
  end)
  A.Up.TrackedMarks[mark] = nil
end

local function EnemyId(enemy)
  if Around(enemy) then
    if enemy.PlayerKey then return tostring(enemy.PlayerKey) end
    if type(enemy.GetUniqueID) == "function" then return tostring(enemy:GetUniqueID()) end
  end
  return tostring(enemy)
end

local function MeshBag(enemy, stamp)
  local now = os.clock()
  if stamp.CachedMesh and stamp.CachedMeshAt and (now - stamp.CachedMeshAt < 3.0) then
    local keep = {}
    for _, m in ipairs(stamp.CachedMesh) do if Around(m) then table.insert(keep, m) end end
    stamp.CachedMesh = keep
    return keep
  end
  local meshes = {}
  if Around(enemy.Mesh) then table.insert(meshes, enemy.Mesh) end
  pcall(function()
    local skel = import("SkeletalMeshComponent")
    if skel and type(enemy.GetComponentsByClass) == "function" then
      local list = enemy:GetComponentsByClass(skel)
      if list then
        local n = type(list.Num) == "function" and list:Num() or #list
        for i = 1, n do
          local comp = type(list.Get) == "function" and list:Get(i - 1) or list[i]
          if Around(comp) and comp ~= enemy.Mesh then table.insert(meshes, comp) end
        end
      end
    end
  end)
  stamp.CachedMesh = meshes; stamp.CachedMeshAt = now
  return meshes
end

local function ArmMeshes(enemy, stamp)
  pcall(function()
    if not A.Up.DyeingArmed then
      local lib = import("KismetSystemLibrary")
      local world = nil
      pcall(function() local GD = require("GameLua.GameCore.Data.GameplayData") local pc = GD.GetPlayerController() if slua.isValid(pc) then world = pc:GetWorld() end end)
      if not world then world = slua.getWorld() end
      if lib and world then lib.ExecuteConsoleCommand(world, "r.EnableDrawDyeingColor 1"); lib.ExecuteConsoleCommand(world, "r.CustomDepth 3"); lib.ExecuteConsoleCommand(world, "r.IdeaOutline.Enable 1"); lib.ExecuteConsoleCommand(world, "r.Highlight.Enable 1"); A.Up.DyeingArmed = true end
    end
    local meshes = MeshBag(enemy, stamp)
    pcall(function() local weapon = enemy:GetCurrentWeapon() if Around(weapon) and Around(weapon.Mesh) then table.insert(meshes, weapon.Mesh) end end)
    local bot = stamp.IsBot or false
    local sig = (bot and "B" or "P") .. ":" .. tostring(#meshes)
    if stamp.Sig == sig and stamp.Dyed then return end
    stamp.Sig = sig; stamp.Dyed = true
    local L = import("LinearColor") or _G.FLinearColor
    local vis = L and L(0, 1, 0, 1) or {R=0, G=255, B=0, A=1}
    local occ = L and L(1, 0, 0, 1) or {R=255, G=0, B=0, A=1}
    for _, m in ipairs(meshes) do
      if Around(m) then
        pcall(function()
          if type(m.SetDrawDyeing) == "function" then
            m:SetDrawDyeing(true); m:SetDrawDyeingMode(1); m:SetVisibleDyeingColor(vis); m:SetOccludedDyeingColor(occ); m:SetDyeingColorFadeDistance(99999.0); m:SetDyeingColorMinMaxDistance(0.0, 99999.0); m:SetDrawHighlight(true); m:OverrideHighlightColor(vis); m:SetHighlightCanBeOccluded(false); m:SetDrawIdeaOutline(true); m:SetIdeaOutlineNew(true); m:SetIdeaOutlineOcclusionHighlight(true); m:OverrideIdeaOutlineColor(vis); m:SetIdeaOutlineOcclusionColor(occ); m:OverrideIdeaOutlineThickness(20.0); m:SetIdeaOverrideOutlineAndOcclusion(true); m:SetRenderCustomDepth(true); m:SetCustomDepthStencilValue(255)
          end
        end)
        pcall(function() m.LDMaxDrawDistance = -99999; m.MaxDrawDistanceOffset = -99999; m.CachedMaxDrawDistance = -99999 end)
      end
    end
  end)
end

local function StripMeshes(enemy, stamp)
  pcall(function()
    if not stamp.Dyed then return end
    for _, m in ipairs(MeshBag(enemy, stamp)) do
      if Around(m) then
        pcall(function()
          if type(m.SetDrawDyeing) == "function" then m:SetDrawDyeing(false); m:SetDrawDyeingMode(0); m:SetDrawHighlight(false); m:SetDrawIdeaOutline(false); m:SetRenderCustomDepth(false) end
        end)
      end
    end
    stamp.Dyed = false; stamp.Sig = ""
  end)
end

local function DrawAntenna(me, foe, pc)
  if not Around(me) or not Around(foe) then return end
  local hud = nil
  pcall(function() if Around(pc) then hud = pc.MyHUD end end)
  if not Around(hud) or type(hud.AddDebugText) ~= "function" then return end
  local black = { R = 0, G = 0, B = 0, A = 255 }
  local baseZ = 105; local step = 120
  for i = 1, 20 do
    local z = baseZ + i * step
    local at = { X = 0, Y = 0, Z = z }
    hud:AddDebugText("|", foe, 0.06, at, at, black, true, false, true, nil, 0.4, true)
  end
  local tip = { X = 0, Y = 0, Z = baseZ + 20 * step + 60 }
  hud:AddDebugText("I", foe, 0.06, tip, tip, black, true, false, true, nil, 0.5, true)
end

local Vhc = {}
function Vhc.StripAll()
  pcall(function()
    if not A.Up.VhcDone then return end
    for id, mesh in pairs(A.Up.VhcDone) do
      if Around(mesh) then
        pcall(function() if type(mesh.SetDrawDyeing) == "function" then mesh:SetDrawDyeing(false); mesh:SetDrawDyeingMode(0); mesh:SetDrawHighlight(false); mesh:SetDrawIdeaOutline(false); mesh:SetRenderCustomDepth(false) end end)
      end
    end
    A.Up.VhcDone = {}
  end)
end

function Vhc.WallScan(pc)
  if not Around(pc) then return end
  pcall(function()
    local now = os.clock()
    if A.Up.VhcScanAt and (now - A.Up.VhcScanAt) < 1.0 then return end
    A.Up.VhcScanAt = now
    local player = pc:GetPlayerCharacterSafety()
    if not Around(player) then return end
    local base = import("STExtraVehicleBase") if not base then return end
    local list = nil
    pcall(function() if Game.GetActorsByClass then list = Game:GetActorsByClass(base) elseif Game.GetAllActorsOfClass then list = Game:GetAllActorsOfClass(base) end end)
    if not list then return end
    local n = type(list.Num) == "function" and list:Num() or #list
    for i = 0, n - 1 do
      local vehicle = type(list.Get) == "function" and list:Get(i) or list[i]
      if Around(vehicle) and type(vehicle.GetMesh) == "function" then
        local id = tostring(vehicle)
        if A.Up.VhcDone and A.Up.VhcDone[id] then goto continue end
        local dist = 0
        pcall(function() if type(player.GetDistanceTo) == "function" then dist = player:GetDistanceTo(vehicle) end end)
        if dist <= 200000 then
          local mesh = vehicle:GetMesh()
          if Around(mesh) and type(mesh.GetMaterial) == "function" then
            pcall(function()
              local L = import("LinearColor") or _G.FLinearColor
              local vis = L and L(1, 1, 0, 1) or {R=255, G=255, B=0, A=1}
              if type(mesh.SetDrawDyeing) == "function" then mesh:SetDrawDyeing(true); mesh:SetDrawDyeingMode(1); mesh:SetVisibleDyeingColor(vis); mesh:SetOccludedDyeingColor(vis); mesh:SetDrawHighlight(true); mesh:OverrideHighlightColor(vis); mesh:SetDrawIdeaOutline(true); mesh:SetIdeaOutlineNew(true); mesh:OverrideIdeaOutlineThickness(12.0); mesh:SetIdeaOverrideOutlineAndOcclusion(true); mesh:SetRenderCustomDepth(true); mesh:SetCustomDepthStencilValue(255) end
            end)
            A.Up.VhcDone = A.Up.VhcDone or {}; A.Up.VhcDone[id] = mesh
            for k, v in pairs(A.Up.VhcDone) do if not Around(v) then A.Up.VhcDone[k] = nil end end
          end
        end
      end
      ::continue::
    end
  end)
end

local Weapons = {}
local WpnColors = { AR = {R=255, G=255, B=0, A=255}, SMG = {R=0, G=255, B=255, A=255}, Sniper = {R=255, G=0, B=0, A=255}, Shotgun = {R=0, G=255, B=0, A=255}, LMG = {R=255, G=255, B=255, A=255}, Pistol = {R=200, G=200, B=200, A=255}, Melee = {R=150, G=150, B=150, A=255}, Special = {R=255, G=0, B=255, A=255}, Scope = {R=0, G=0, B=255, A=255} }
local WpnDb = {
  [101001] = {"AKM","AR"}, [101002] = {"M16A4","AR"}, [101003] = {"SCAR-L","AR"}, [101004] = {"M416","AR"}, [101005] = {"Groza","AR"}, [101006] = {"AUG","AR"}, [101007] = {"QBZ","AR"}, [101008] = {"M762","AR"}, [101009] = {"Mk47 Mutant","AR"}, [101010] = {"G36C","AR"}, [101011] = {"AC-VAL","AR"}, [101012] = {"Honey Badger","AR"}, [101100] = {"FAMAS","AR"}, [101102] = {"ACE32","AR"},
  [102001] = {"UZI","SMG"}, [102002] = {"UMP45","SMG"}, [102003] = {"Vector","SMG"}, [102004] = {"Thompson SMG","SMG"}, [102005] = {"PP-19 Bizon","SMG"}, [102007] = {"MP5K","SMG"}, [102008] = {"JS9","SMG"}, [102105] = {"P90","SMG"},
  [103001] = {"Kar98K","Sniper"}, [103002] = {"M24","Sniper"}, [103003] = {"AWM","Sniper"}, [103004] = {"SKS","Sniper"}, [103005] = {"VSS","Sniper"}, [103006] = {"Mini14","Sniper"}, [103007] = {"Mk14","Sniper"}, [103008] = {"Win94","Sniper"}, [103009] = {"SLR","Sniper"}, [103010] = {"QBU","Sniper"}, [103011] = {"Mosin Nagant","Sniper"}, [103012] = {"AMR","Sniper"}, [103100] = {"Mk12","Sniper"},
  [104001] = {"S686","Shotgun"}, [104002] = {"S1897","Shotgun"}, [104003] = {"S12K","Shotgun"}, [104004] = {"DBS","Shotgun"},
  [105001] = {"M249","LMG"}, [105002] = {"DP-28","LMG"}, [105003] = {"M134","LMG"}, [105010] = {"MG3","LMG"},
  [106001] = {"P92","Pistol"}, [106002] = {"P1911","Pistol"}, [106003] = {"R1895","Pistol"}, [106004] = {"P18C","Pistol"}, [106005] = {"R45","Pistol"}, [106006] = {"Sawed-off","Pistol"}, [106008] = {"Skorpion","Pistol"}, [106010] = {"Desert Eagle","Pistol"},
  [107001] = {"Crossbow","Special"}, [107002] = {"RPG-7","Special"}, [107003] = {"Riot Shield","Special"},
  [108001] = {"Machete","Melee"}, [108002] = {"Crowbar","Melee"}, [108003] = {"Sickle","Melee"}, [108004] = {"Pan","Melee"}, [108005] = {"Dagger","Melee"},
  [203001] = {"Red Dot Sight","Scope"}, [203002] = {"Holographic Sight","Scope"}, [203003] = {"2x Scope","Scope"}, [203004] = {"4x Scope","Scope"}, [203005] = {"8x Scope","Scope"}, [203014] = {"3x Scope","Scope"}, [203015] = {"6x Scope","Scope"}
}

function Weapons.Scan(pc)
  if not Around(pc) then return end
  pcall(function()
    local now = os.clock()
    if A.Up.WpnScanAt and (now - A.Up.WpnScanAt) < 1.0 then return end
    A.Up.WpnScanAt = now; A.Up.NearbyWeapons = {}
    local player = pc:GetPlayerCharacterSafety() if not Around(player) then return end
    local cls = import("PickUpWrapperActor") or import("STPickupWrapperActor") if not cls then return end
    local list = nil
    pcall(function() if Game.GetActorsByClass then list = Game:GetActorsByClass(cls) elseif Game.GetAllActorsOfClass then list = Game:GetAllActorsOfClass(cls) end end)
    if not list then return end
    local n = type(list.Num) == "function" and list:Num() or #list
    for i = 0, n - 1 do
      local item = type(list.Get) == "function" and list:Get(i) or list[i]
      if Around(item) then
        local dist = 0
        pcall(function() if type(player.GetDistanceTo) == "function" then dist = player:GetDistanceTo(item) end end)
        if dist <= 7000 then
          local itemId = nil
          pcall(function() if item.DefineID then itemId = item.DefineID.TypeSpecificID or item.DefineID end end)
          if not itemId and item.DefineId then itemId = item.DefineId end
          if WpnDb[itemId] then A.Up.NearbyWeapons[#A.Up.NearbyWeapons + 1] = { actor = item, id = itemId } end
        end
      end
    end
  end)
end

function Weapons.Draw(pc)
  if not Around(pc) then return end
  local hud = nil
  pcall(function() hud = pc.MyHUD end)
  if not Around(hud) or type(hud.AddDebugText) ~= "function" then return end
  local player = pc:GetPlayerCharacterSafety() if not Around(player) or not A.Up.NearbyWeapons then return end
  for _, entry in ipairs(A.Up.NearbyWeapons) do
    local item = entry.actor
    if Around(item) then
      local info = WpnDb[entry.id]
      if info then
        pcall(function()
          local distM = 0
          if type(player.GetDistanceTo) == "function" then distM = math.floor(player:GetDistanceTo(item) / 100) end
          local text = info[1] .. " [" .. tostring(distM) .. "m]"
          local color = WpnColors[info[2]]
          hud:AddDebugText(text, item, 0.06, {X=0, Y=0, Z=50}, {X=0, Y=0, Z=50}, color, true, false, true, nil, 0.8, true)
        end)
      end
    end
  end
end

local Gfx = {}
function Gfx.PushFps(target)
  pcall(function()
    local db = require("client.slua.umg.NewSetting.GraphicsNew.GraphicSettingDB")
    local inst = db and db.GetGameInstance and db.GetGameInstance()
    if inst and type(inst.ExecuteCMD) == "function" then inst:ExecuteCMD("t.MaxFPS", tostring(target)); inst:ExecuteCMD("r.FrameRateLimit", tostring(target)) end
  end)
end
function Gfx.Unlock()
  if A.Up.GfxReady then return end
  pcall(function()
    local lgs = require("client.slua.logic.setting.logic_setting_graphics")
    if lgs and lgs.SetFPS and not lgs._AegisFpsHooked then
      local prev = lgs.SetFPS
      lgs.SetFPS = function(gameInstance, FPSLevel) if prev then prev(gameInstance, FPSLevel) end if FPSLevel == 8 then Gfx.PushFps(165) end end
      lgs._AegisFpsHooked = true
    end
  end)
  A.Up.GfxReady = true
end

local Menu = {}
function Menu.Wire()
  if A.Up.MenuWired then return end
  local loc = _G.LocUtil
  if not loc then local ok, m = pcall(require, "client.common.LocUtil") if ok and m then loc = m end end
  if loc and not loc._AegisLocHooked then
    local FakeText = { [999000] = "MOHSIN MENU", [999001] = "Visuals (ESP)" }
    for _, fn in ipairs({"GetLocalizeResStr", "GetText", "GetTextByID", "GetLocalText", "GetLocalizeStr"}) do
      if loc[fn] then
        local old = loc[fn]
        loc[fn] = function(id, ...)
          if FakeText[id] then return FakeText[id] end
          if type(id) == "string" then if FakeText[tonumber(id)] then return FakeText[tonumber(id)] end if not tonumber(id) then return id end end
          if old then return old(id, ...) end return ""
        end
      end
    end
    loc._AegisLocHooked = true
  end
  local okPd, pageDef = pcall(require, "client.logic.NewSetting.SettingPageDefine")
  local okCat, catalog = pcall(require, "client.logic.NewSetting.SettingCatalog")
  if not okPd or not pageDef or not okCat or not catalog then return end
  if not pageDef.ModMenu then
    local okAlias, alias = pcall(require, "client.slua.umg.NewSetting.Item.AliasMap")
    if not okAlias or not alias then return end
    local stack = {
    { Key = "ModMenu_SpeedHack_Ex", UI = alias.TitleSwitcher, Text = "🚀 Speed Boost", ExpandIndex = 0, GetFunc = function() return A.Config.SpeedHack end, SetFunc = function(c, v) SetMemorySpeedHack(v) return true end },
      { Key = "ModMenu_SpeedPercent", UI = alias.Slider, Text = "   Speed % (100-500)", ExpandHandle = "ModMenu_SpeedHack_Ex", MinValue = 0, MaxValue = 100, min = 0, max = 100, GetFunc = function() return ((A.Config.SpeedPercent or 300) - 100) / 4.0 end, SetFunc = function(c, v) SetMemorySpeedPercent(100 + (v * 4.0)) return true end },
      { Key = "ModMenu_Wallhack", UI = alias.Switcher, Text = "Wallhack", GetFunc = function() return A.Config.Chams end, SetFunc = function(c, v) A.Config.Chams = v return true end },
      { Key = "ModMenu_WallVehicle", UI = alias.Switcher, Text = "Wallhack Vichel", GetFunc = function() return A.Config.WallVehicle end, SetFunc = function(c, v) A.Config.WallVehicle = v return true end },
      { Key = "ModMenu_Antenna", UI = alias.Switcher, Text = "Antenna", GetFunc = function() return A.Config.Antenna end, SetFunc = function(c, v) A.Config.Antenna = v return true end },
      { Key = "ModMenu_Meter", UI = alias.Switcher, Text = "Distance/Meter/Name", GetFunc = function() return A.Config.MeterMarks end, SetFunc = function(c, v) A.Config.MeterMarks = v return true end },
      { Key = "ModMenu_165FPS", UI = alias.Switcher, Text = "165FPS", GetFunc = function() return A.Config.HighFps end, SetFunc = function(c, v) A.Config.HighFps = v; A.Up.GfxReady = false return true end },
      { Key = "ModMenu_IpadView", UI = alias.TitleSwitcher, Text = "Ipad View", ExpandIndex = 0, GetFunc = function() return A.Config.Ipad end, SetFunc = function(c, v) A.Config.Ipad = v return true end },
      { Key = "ModMenu_IpadFOV", UI = alias.Slider, Text = "   Ipad FOV", ExpandHandle = "ModMenu_IpadView", MinValue = 1, MaxValue = 100, min = 1, max = 100, GetFunc = function() return (A.Config.IpadFov or 120) - 90 end, SetFunc = function(c, v) A.Config.IpadFov = 90 + v return true end },
      { Key = "ModMenu_Weapons", UI = alias.Switcher, Text = "Weapons", GetFunc = function() return A.Config.Weapons end, SetFunc = function(c, v) A.Config.Weapons = v return true end },
    }
    pageDef.ModMenu = { Key = "ModMenu", Text = 999000, UIKey = "Setting_Page_Privacy", Category = { { Key = "Cat_ESP", Text = 999001, Stack = stack } } }
    for i = #catalog, 1, -1 do if type(catalog[i]) == "table" and catalog[i].Key == "ModMenu" then table.remove(catalog, i) end end
    table.insert(catalog, 1, pageDef.ModMenu)
  end
  A.Up.MenuWired = true
end

function Menu.Announce()
  if A.Up.Announced then return end
  pcall(function() Menu.Wire(); OnScreen("Mod Menu Added!\nOpen Settings (Gear icon) -> SOKU  MENU."); A.Up.Announced = true end)
end

local MOKING = {}
function MOKING.ShowTopText()
  pcall(function()
    local sh = import("ScriptHelperClient")
    if sh and sh.AddOnScreenDebugMessage then sh.AddOnScreenDebugMessage("OWNER +92 [ 03121808681 ]", -1, 1.0, {R = 0, G = 1, B = 1, A = 1}, {X = 0.85, Y = 0.85}) end
  end)
end
function MOKING.OnMatchEnter()
  if MOKING._matchEntered then return end
  MOKING._matchEntered = true
  MOKING.ShowTopText()
end

A.Up.Pulse = (A.Up.Pulse or 0) + 1
local myPulse = A.Up.Pulse
A.Up.TrackedMarks = A.Up.TrackedMarks or {}
A.Up.Targets = A.Up.Targets or {}

local function Beat()
  if myPulse ~= A.Up.Pulse then return end
  -- Keep every menu/feature hidden until the online key login succeeds.
  if not _G.AHMADAuthActive or not _G.AHMADAuthActive() then return end
  if not _G.__AegisFeaturesStartedAfterLicense then
    _G.__AegisFeaturesStartedAfterLicense = true
    pcall(Shield.InstallAll)
    pcall(STog.Start)
  end

  if isExpired then
    if not _G.LexusNotifiedExpire then
      _G.LexusNotifiedExpire = true
      pcall(function() local sh = import("ScriptHelperClient") if sh and sh.AddOnScreenDebugMessage then sh.AddOnScreenDebugMessage("SOKU TELEGRAM @SOKU عشان التجديد", -1, 5.0, {R=1, G=0, B=0, A=1}, {X=1.2, Y=1.2}) end end)
      ExpiredTick()
    end
    pcall(function()
      if _G.SpeedHackState and _G.SpeedHackState.currentChar then
        local cm = _G.SpeedHackState.currentChar.STCharacterMovement or _G.SpeedHackState.currentChar.CharacterMovement
        if cm then
          if _G.SpeedHackState.saved and _G.SpeedHackState.saved.walkSpeed and cm.MaxWalkSpeed then cm.MaxWalkSpeed = _G.SpeedHackState.saved.walkSpeed end
          if _G.SpeedHackState.saved and _G.SpeedHackState.saved.accel and cm.MaxAcceleration then cm.MaxAcceleration = _G.SpeedHackState.saved.accel end
        end
        _G.SpeedHackState.currentChar = nil
      end
    end)
    return
  end

  pcall(function()
    if not A.Up.NativeReady and not A.Up.NativePriming then A.Up.NativePriming = true; Esp.PrimeNativeMarks() end
    if A.Config.HighFps and not A.Up.GfxReady then Gfx.Unlock() end
  end)

  pcall(SpeedHackBeatTick)

  -- Soku toggle UI — PC-change aware, re-creates after every match
  pcall(function()
    if _G.SokuToggle then
      local ST = _G.SokuToggle
      local curPC = GetCurrentPC()
      if Around(curPC) then
        -- PC changed? hard reset everything and re-create
        if ST._pc ~= curPC then
          ST._pc = curPC
          ST._attached = false
          ST._lastState = nil
          ST.UI = nil
          ST.Border = nil
          ST.Text = nil
          ST.Slot = nil
          ST.Canvas = nil
          ST.CreateUI()
          ST.Attach()
        else
          -- same PC: ensure UI still alive (throttled)
          if not Around(ST.UI) then
            local now = os.clock()
            if not ST._lastCreateAttempt or (now - ST._lastCreateAttempt) > 0.5 then
              ST._lastCreateAttempt = now
              ST.Canvas = nil
              ST.CreateUI()
            end
          end
          -- ensure attach timer exists
          if not ST._attached or not Around(ST._pc) then
            ST._attached = false
            ST.Attach()
          end
        end
        -- state sync
        local cur = A.Config.SpeedHack == true
        if cur ~= ST._lastState then ST.UpdateUI() end
      end
    end
  end)

  if A.Config.SpeedHack and SH.diagMsg ~= "" and SH.lastBeatTick > 0 then
    local now = os.clock()
    if not SH.lastDiagShow or now - SH.lastDiagShow > 1.0 then
      SH.lastDiagShow = now
      pcall(function() local sh = import("ScriptHelperClient") if sh and sh.AddOnScreenDebugMessage then sh.AddOnScreenDebugMessage("[SpeedHack] " .. SH.diagMsg, 1, 1.0, {R=0, G=1, B=1, A=1}, {X=0.85, Y=0.22}) end end)
    end
  end

  local okData, GameplayData = pcall(require, "GameLua.GameCore.Data.GameplayData")
  if not okData or not GameplayData then return end
  local pc = GameplayData.GetPlayerController()
  local me = nil
  if Around(pc) then me = pc:GetPlayerCharacterSafety() end

  pcall(FB.Tick, pc)

  if not Around(me) then
    for mark in pairs(A.Up.TrackedMarks) do LiftMark(mark) end
    for key, stamp in pairs(A.Up.Targets) do if stamp.enemy then StripMeshes(stamp.enemy, stamp) end A.Up.Targets[key] = nil end
    MOKING._matchEntered = false
    return
  end

  Menu.Announce()
  MOKING.OnMatchEnter()
  MOKING.ShowTopText()

  if A.Config.WallVehicle then Vhc.WallScan(pc) else Vhc.StripAll() end
  if A.Config.Weapons then Weapons.Scan(pc); Weapons.Draw(pc) else A.Up.NearbyWeapons = {} end

  pcall(function()
    local cam = me.ThirdPersonCameraComponent
    if Around(cam) and not me.bIsWeaponAiming then
      local target = 90
      if A.Config.Ipad then target = A.Config.IpadFov or 120 end
      if cam.FieldOfView ~= target then cam.FieldOfView = target end
    end
  end)

  local squad = {}
  pcall(function() if GameplayData.GetAllPlayerCharacters then squad = GameplayData.GetAllPlayerCharacters() or {} end end)
  local myTeam = me.TeamID or 0

  local aliveKeys = {}
  for _, foe in pairs(squad) do if Around(foe) and foe ~= me then aliveKeys[EnemyId(foe)] = true end end
  for key, stamp in pairs(A.Up.Targets) do
    if not aliveKeys[key] then
      if stamp.enemy then
        StripMeshes(stamp.enemy, stamp)
        if stamp.healthMark then LiftMark(stamp.healthMark); stamp.healthMark = nil end
        if stamp.meterMark then LiftMark(stamp.meterMark); stamp.meterMark = nil end
      end
      A.Up.Targets[key] = nil
    end
  end

  for _, foe in pairs(squad) do
    if Around(foe) and foe ~= me and foe.TeamID ~= myTeam then
      local gone = false
      pcall(function() if foe.HealthStatus ~= nil and foe.HealthStatus == 2 then gone = true end end)
      local key = EnemyId(foe)
      A.Up.Targets[key] = A.Up.Targets[key] or { enemy = foe }
      local stamp = A.Up.Targets[key]
      stamp.IsBot = IsBot or false

      if not gone then
        if A.Config.Chams then ArmMeshes(foe, stamp) else StripMeshes(foe, stamp) end
        if A.Config.Antenna then DrawAntenna(me, foe, pc) end
        if A.Config.MeterMarks then
          if not stamp.healthMark then stamp.healthMark = PlaceMark(1006, {X=0,Y=0,Z=0}, 0, "", 4, foe) end
          if not stamp.meterMark then stamp.meterMark = PlaceMark(9999, {X=0,Y=0,Z=0}, 0, "", 4, foe) end
        else
          if stamp.healthMark then LiftMark(stamp.healthMark); stamp.healthMark = nil end
          if stamp.meterMark then LiftMark(stamp.meterMark); stamp.meterMark = nil end
        end
      else
        StripMeshes(foe, stamp)
        if stamp.healthMark then LiftMark(stamp.healthMark); stamp.healthMark = nil end
        if stamp.meterMark then LiftMark(stamp.meterMark); stamp.meterMark = nil end
      end
    end
  end
end

local function Pulse()
  if myPulse ~= A.Up.Pulse then return end
  pcall(Beat)
  local interval = 0.012
  if A.Up.Heartbeat and A.Up.Heartbeat > 0 then interval = A.Up.Heartbeat / 1000 end
  Later(interval, Pulse)
end

_G.__AegisStartAfterLicense = function()
  if not _G.AHMADAuthActive or not _G.AHMADAuthActive() then return end
  local delay = math.random(150, 450) / 1000
  Later(delay, function()
    if not _G.AHMADAuthActive or not _G.AHMADAuthActive() then return end
    pcall(Shield.InstallAll)
    pcall(STog.Start)
  end, true)
end

pcall(function()
  Later(2.0, function()
    if isExpired then ExpiredTick(); return end
    pcall(STog.Start)
    Pulse()
  end, true)
end)

local class = require("class")
local CCharacterBase = require("GameLua.GameCore.Framework.CharacterBase")
local CBRPlayerCharacterBase = class(CCharacterBase, nil, BRPlayerCharacterBase)
return require("combine_class").DeclareFeature(CBRPlayerCharacterBase, {
  { SkyTransition = "GameLua.Mod.BaseMod.Gameplay.Feature.SkyControl.PlayerCharacterSkyTransitionFeature" },
  { CarryDeadBoxFeature = "GameLua.Mod.Library.GamePlay.Feature.CarryDeadBoxFeature" },
  { SpecialSuitFeature = "GameLua.Mod.Library.GamePlay.Feature.SpecialSuitFeature" },
  { TeleportPawnFeature = "GameLua.Mod.Library.GamePlay.Feature.TeleportPawnFeature" },
  { LifterControl = "GameLua.Mod.BaseMod.Gameplay.Feature.Player.CharacterLifterControlFeature" },
  { FinalKillEffect = "GameLua.Mod.BaseMod.Gameplay.Feature.Player.PlayerCharacterFinalKillEffectFeature" },
  { CampFeature = "GameLua.Mod.BaseMod.Gameplay.Feature.Camp.PlayerCharacterCampFeature" },
  { BuildAircraftVehicleFeature = "GameLua.Mod.BaseMod.Gameplay.Feature.PlayerCharacterBuildVehicleFeature" },
  { UnifiedBuildVehicleFeature = "GameLua.Mod.BaseMod.Gameplay.Feature.UnifiedBuildVehicleFeature" },
  { CommonBornlandTransformFeature = "GameLua.Mod.BaseMod.Gameplay.Feature.HeroPropFeature.CommonBornlandTransformFeature" },
  { ParachuteFormation = "GameLua.Mod.BaseMod.Gameplay.Feature.ParachuteFormationFeature" },
  { ParachuteSprint = "GameLua.Mod.BaseMod.Gameplay.Feature.Parachute.ParachuteSprintFeature" },
  { GeneralShowSpotFeature = "GameLua.Mod.BRMod.Gameplay.Feature.PlayerCharacterGeneralShowSpotFeature" },
  { FPPAnimMonitor = "GameLua.Mod.BaseMod.Gameplay.Feature.Player.FPPAnimMonitorFeature" }
}, "BRPlayerCharacterBase")
