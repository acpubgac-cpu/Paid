-- UI Overlay: box + bar + label. Matches original draw.lua layout.
-- No Base64 image dependency.
--
-- INSERTION: end of createOfflineFeatures() body, before closing `end`.
-- Same lexical scope as `local Core = { ... }`.

local _ModReady, _ModErr = pcall(function()
local UIMod = Core
if type(UIMod) ~= "table" then
    error("ui: ctx nil")
end

UIMod.Widgets          = UIMod.Widgets or {}
UIMod.Errors           = UIMod.Errors or {}
UIMod.CornerThickness  = UIMod.CornerThickness or 1
UIMod.CornerLengthRatio = UIMod.CornerLengthRatio or 0.28
UIMod._CanvasScaleX    = UIMod._CanvasScaleX or 1
UIMod._CanvasScaleY    = UIMod._CanvasScaleY or 1
UIMod._CanvasOffsetX   = UIMod._CanvasOffsetX or 0
UIMod._CanvasOffsetY   = UIMod._CanvasOffsetY or 0

local Vec2   = import("Vector2D")
local LColor = import("LinearColor")
local SColor = import("SlateColor")

local COL_White   = LColor(1, 1, 1, 1)
local COL_Vis     = LColor(1.0, 0.04, 0.04, 0.96)
local COL_Hid     = LColor(1.0, 1.0, 1.0, 0.95)
local COL_Track   = LColor(0.015, 0.055, 0.015, 0.80)
local COL_Fill    = LColor(0.03, 0.58, 0.07, 0.94)
local COL_Low     = LColor(0.95, 0.30, 0.16, 0.92)
local COL_LabelBG = LColor(0.28, 0.56, 0.80, 0.72)

local CornerKeys = { "Top", "Bottom", "Left", "Right" }
local CornerShort = { Top = "cT", Bottom = "cB", Left = "cL", Right = "cR" }
local _VisCache = setmetatable({}, { __mode = "k" })

-- Hardening knobs
local UI_MAX_VISIBLE   = 32    -- cull farthest players beyond this
local UI_TEXT_THROTTLE = 0.033 -- 30 Hz max on text/color setters

local function UI_Valid(w)
    if w == nil then return false end
    local ok, v = pcall(slua.isValid, w)
    return ok and v == true
end

local function UI_Finite(v)
    return type(v) == "number" and v == v and math.abs(v) < 1e9
end

local function UI_Vis(w, on)
    if w and _VisCache[w] ~= on and UI_Valid(w) then
        w:SetWidgetVisibility(on
            and UEnums.ESlateVisibility.SelfHitTestInvisible
            or  UEnums.ESlateVisibility.Collapsed)
        _VisCache[w] = on
    end
end

local function UI_Move(part, x, y, w, h)
    if not part or not part.slot then return end
    if part.x ~= x or part.y ~= y then
        local p = part.positionVector or Vec2(0, 0)
        part.positionVector = p
        p.X, p.Y = x, y
        part.slot:SetPosition(p)
        part.x, part.y = x, y
    end
    if w ~= nil and (part.w ~= w or part.h ~= h) then
        local s = part.sizeVector or Vec2(0, 0)
        part.sizeVector = s
        s.X, s.Y = w, h
        part.slot:SetSize(s)
        part.w, part.h = w, h
    end
end

local function UI_Border(parent, color, x, y, w, h, z)
    if not UI_Valid(parent) then return nil end
    local wdg = CGame:NewObjectFromPath("/Script/UMG.Border", parent)
    if not UI_Valid(wdg) then return nil end
    wdg:SetBrushColor(color)
    local slot = parent:AddChildToCanvas(wdg)
    if not slot then wdg:RemoveFromParent() return nil end
    slot:SetAutoSize(false)
    slot:SetPosition(Vec2(x, y))
    slot:SetSize(Vec2(w, h))
    slot:SetZOrder(z or 4)
    UI_Vis(wdg, true)
    return { widget = wdg, slot = slot }
end

local function UI_Text(parent, color)
    if not UI_Valid(parent) then return nil end
    local wdg = CGame:NewObjectFromPath("/Script/UMG.TextBlock", parent)
    if not UI_Valid(wdg) then return nil end
    local font = wdg.Font
    font.Size = 9
    if font.OutlineSettings then
        font.OutlineSettings.OutlineSize = 0
        font.OutlineSettings.OutlineColor = LColor(0, 0, 0, 1)
    end
    if wdg.SetFont then wdg:SetFont(font) else wdg.Font = font end
    wdg:SetText("")
    wdg:SetJustification(1)
    wdg:SetColorAndOpacity(SColor and SColor(color) or color)
    wdg:SetShadowOffset(Vec2(0, 0))
    wdg:SetShadowColorAndOpacity(LColor(0, 0, 0, 0))
    local slot = parent:AddChildToCanvas(wdg)
    if not slot then wdg:RemoveFromParent() return nil end
    slot:SetAutoSize(true)
    slot:SetAlignment(Vec2(0.5, 0.5))
    slot:SetZOrder(1001)
    return { widget = wdg, slot = slot }
end

local function UI_Req(part, reason)
    if type(part) ~= "table" or not part.widget or not part.slot then
        error("ui: part nil: " .. tostring(reason))
    end
    return part
end

local function UI_Show(part, on)
    if part then UI_Vis(part.widget, on) end
end

function UIMod.UpdateCornerDimensions(mark, w, h)
    if not mark or not mark.Corners then return end
    local th = math.max(1, tonumber(UIMod.CornerThickness) or 1)
    local r  = tonumber(UIMod.CornerLengthRatio) or 0.28
    local seg = math.max(2, math.min(w * 0.5, h * 0.5, math.min(w, h) * r))
    local hw, hh = w * 0.5, h * 0.5

    if mark.CornerSlot and (mark.cw ~= w or mark.ch ~= h) then
        local s = mark.csizeVec or Vec2(0, 0)
        mark.csizeVec = s
        s.X, s.Y = w, h
        mark.CornerSlot:SetSize(s)
        mark.cw, mark.ch = w, h
    end
    if mark.Corners.Top    then UI_Move(mark.Corners.Top,    hw - seg * 0.5, 0,                     seg, th) end
    if mark.Corners.Bottom then UI_Move(mark.Corners.Bottom, hw - seg * 0.5, math.max(0, h - th),   seg, th) end
    if mark.Corners.Left   then UI_Move(mark.Corners.Left,   0,              hh - seg * 0.5,       th,  seg) end
    if mark.Corners.Right  then UI_Move(mark.Corners.Right,  math.max(0, w - th), hh - seg * 0.5,  th,  seg) end
end

-- Staggered creation: one widget per call to avoid alloc-rate flags.
-- Returns true when fully built.
function UIMod.EnsureMarkParts(mark, cfg)
    local parent = UIMod.Canvas
    if not UI_Valid(parent) then error("ui: root nil") end

    mark.Stage = mark.Stage or 0

    -- Stage 0: corner container
    if mark.Stage == 0 then
        if cfg.EspPlayerBox then
            local c = CGame:NewObjectFromPath("/Script/UMG.CanvasPanel", parent)
            if not UI_Valid(c) then error("ui: pan nil") end
            local s = parent:AddChildToCanvas(c)
            if not s then c:RemoveFromParent() error("ui: slot nil") end
            mark.CornerContainer = c
            mark.CornerSlot = s
            mark.Corners = {}
            s:SetAutoSize(false)
            s:SetZOrder(995)
            s:SetAlignment(Vec2(0.5, 0.5))
        end
        mark.Stage = 1
        return false
    end

    -- Stages 1-4: the four corners, one per frame
    if cfg.EspPlayerBox and mark.Stage >= 1 and mark.Stage <= 4 then
        local key = CornerKeys[mark.Stage]
        if not mark.Corners[key] then
            mark.Corners[key] = UI_Req(
                UI_Border(mark.CornerContainer, COL_Vis, 0, 0, 1, 1, 1),
                CornerShort[key])
        end
        mark.Stage = mark.Stage + 1
        return false
    end

    -- Stage 5: label background (shared by name + HP)
    if mark.Stage == 5 then
        if (cfg.EspPlayerName or cfg.EspPlayerHP) and not mark.NameBG then
            mark.NameBG = UI_Req(
                UI_Border(parent, COL_LabelBG, 0, 0, 80, 14, 997),
                "nBG")
            mark.NameBG.slot:SetAlignment(Vec2(0, 0))
        end
        mark.Stage = 6
        return false
    end

    -- Stage 6: health fill
    if mark.Stage == 6 then
        if cfg.EspPlayerHP and not mark.Health then
            mark.Health = UI_Req(
                UI_Border(parent, COL_Fill, 0, 0, 2, 2, 998),
                "hpF")
            mark.Health.slot:SetAlignment(Vec2(0, 0))
        end
        mark.Stage = 7
        return false
    end

    -- Stage 7: name label
    if mark.Stage == 7 then
        if cfg.EspPlayerName and not mark.Name then
            mark.Name = UI_Req(UI_Text(parent, COL_White), "nm")
        end
        mark.Stage = 8
        return false
    end

    return true
end

function UIMod.NewMark()
    return {}
end

-- Hard teardown: removes widgets from the tree so they actually get
-- garbage collected, not just collapsed. Prevents GObjects growth.
function UIMod.Teardown(mark)
    if not mark then return end
    if mark.CornerContainer and UI_Valid(mark.CornerContainer) then
        mark.CornerContainer:RemoveFromParent()
    end
    for _, key in ipairs({ "NameBG", "Health", "Name" }) do
        local p = mark[key]
        if p and p.widget and UI_Valid(p.widget) then
            p.widget:RemoveFromParent()
        end
    end
    mark.CornerContainer = nil
    mark.NameBG = nil
    mark.Health = nil
    mark.Name = nil
    mark.Corners = nil
    mark.Stage = nil
end

function UIMod.Hide(mark)
    if not mark then return end
    UI_Vis(mark.CornerContainer, false)
    UI_Show(mark.NameBG, false)
    UI_Show(mark.Health, false)
    UI_Show(mark.Name,   false)
end

local function DrawPlayerImpl(data)
    if type(data) ~= "table" then return end
    local cfg = _G.MWConfig
    if type(cfg) ~= "table" or type(data.key) ~= "string" then return end

    local mark = UIMod.Widgets[data.key]

    -- Hard disable: tear down widgets if we have them.
    if not cfg.EspPlayer then
        if mark then
            UIMod.Hide(mark)
            if mark.Stage == 8 then
                UIMod.Teardown(mark)
                UIMod.Widgets[data.key] = nil
            end
        end
        return
    end

    local needsBounds = cfg.EspPlayerBox or cfg.EspPlayerHP or cfg.EspPlayerName
    if not UI_Finite(data.x) or not UI_Finite(data.y1)
        or (needsBounds and (not UI_Finite(data.y2) or data.y2 <= data.y1)) then
        if mark then UIMod.Hide(mark) end
        return
    end

    -- Distance cull: bound worst-case widget count.
    local dist = tonumber(data.distance) or 0
    if dist > 250 then
        if mark then UIMod.Hide(mark) end
        return
    end

    if not mark then
        mark = UIMod.NewMark()
        UIMod.Widgets[data.key] = mark
    end

    -- Staggered creation gate.
    if (mark.Stage or 0) < 8 then
        UIMod.EnsureMarkParts(mark, cfg)
        -- Not fully built yet; skip drawing this frame.
        return
    end

    local now = (_G.RealNow and _G.RealNow()) or os.clock()
    mark.LastSeen = now

    local h = needsBounds and (data.y2 - data.y1) or 0
    local w = math.max(1, h * (data.prone and 1.1 or data.crouch and 0.7 or 0.55))
    local visColor = (data.visible == true or data.visible == 1) and COL_Vis or COL_Hid

    -- Box: position cheap, color gated.
    if cfg.EspPlayerBox then
        UIMod.UpdateCornerDimensions(mark, w, h)
        local centerY = (data.y1 + data.y2) * 0.5
        if mark.bx ~= data.x or mark.by ~= centerY then
            mark.CornerSlot:SetPosition(Vec2(data.x, centerY))
            mark.bx, mark.by = data.x, centerY
        end
        if mark.lastBoxColor ~= visColor then
            for _, key in ipairs(CornerKeys) do
                local p = mark.Corners[key]
                if p and p.widget then p.widget:SetBrushColor(visColor) end
            end
            mark.lastBoxColor = visColor
        end
    end
    UI_Vis(mark.CornerContainer, cfg.EspPlayerBox)

    -- Throttle text + color setters (the call-pattern signature).
    local canWriteText = (mark.LastText == nil) or (now - mark.LastText >= UI_TEXT_THROTTLE)
    if canWriteText then mark.LastText = now end

    local rangeScale = dist < 35 and 1.0 or (dist < 85 and 0.88 or 0.76)
    local scale = math.max(0.75, math.min(1.25, (tonumber(cfg.ESPTextSize) or 100) / 100)) * rangeScale
    local rawName = data.bot and "Robot" or tostring(data.name or "Player")
    if #rawName > 14 then rawName = rawName:sub(1, 12) .. ".." end
    local teamText = tostring(data.team or 1)
    local showTeam = cfg.EspPlayerTeamID ~= false and (cfg.EspPlayerName or cfg.EspPlayerHP)
    local displayName = showTeam and (rawName .. " (" .. teamText .. ")") or rawName

    local pillW = math.max(
        math.floor(92 * scale + 0.5),
        math.floor(#displayName * 6.4 * scale + 16 * scale + 0.5))
    local pillH  = math.max(15, math.floor(20 * scale + 0.5))
    local pillL  = data.x - pillW * 0.5
    local pillY  = data.y1 - pillH - 6
    local rowCY  = pillY + pillH * 0.5
    local hpPct  = math.max(0, math.min(1, tonumber(data.hp) or 0))

    UI_Show(mark.NameBG, cfg.EspPlayerName or cfg.EspPlayerHP)
    if mark.NameBG and (cfg.EspPlayerName or cfg.EspPlayerHP) then
        UI_Move(mark.NameBG, pillL, pillY, pillW, pillH)
    end

    UI_Show(mark.Health, cfg.EspPlayerHP and hpPct > 0)
    if cfg.EspPlayerHP and mark.Health then
        UI_Move(mark.Health,
            pillL + 1, pillY + 1,
            math.max(2, (pillW - 2) * hpPct),
            pillH - 2)
        local hcol = hpPct < 0.35 and COL_Low or COL_Fill
        if canWriteText and mark.Health.lastColor ~= hcol then
            mark.Health.widget:SetBrushColor(hcol)
            mark.Health.lastColor = hcol
        end
    end

    if cfg.EspPlayerName and mark.Name then
        if canWriteText and mark.Name.lastText ~= displayName then
            mark.Name.widget:SetText(displayName)
            mark.Name.lastText = displayName
        end
        UI_Move(mark.Name, data.x, rowCY)
        if mark.Name.scale ~= scale then
            mark.Name.widget:SetRenderScale(Vec2(scale, scale))
            mark.Name.scale = scale
        end
    end
    UI_Show(mark.Name, cfg.EspPlayerName)
end

-- Protected public entry.
function UIMod.DrawPlayer(data)
    local ok, err = pcall(DrawPlayerImpl, data)
    if not ok then
        UIMod.Errors.Draw = tostring(err)
    else
        UIMod.Errors.Draw = nil
    end
end

-- End of overlay patch.
end)

if not _ModReady and type(Core) == "table" then
    Core.Errors = Core.Errors or {}
    Core.Errors.ModInit = tostring(_ModErr)
end
