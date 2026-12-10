-- Copyright (c) 2026 Sirius Scan. SPDX-License-Identifier: MIT
-- Harmless Scribe selftest module for verifying the Sirius Scribe module channel.
-- Not a vulnerability check; emits an informational finding only when the target
-- explicitly returns the x-sirius-selftest response header.

local WEB_SERVICES = {
  ["http"] = true,
  ["https"] = true,
  ["http-alt"] = true,
  ["https-alt"] = true,
  ["ssl/http"] = true,
  ["http-proxy"] = true,
}

local WEB_PORTS = {
  [80] = true,
  [443] = true,
  [8080] = true,
  [8443] = true,
}

return {
  api_version = 1,

  rule = function(target, _args)
    if target.protocol ~= "tcp" or not target.port or target.port <= 0 then
      return false
    end

    if type(target.state) == "string" and string.lower(target.state) == "closed" then
      return false
    end

    local service = target.service
    if type(service) == "string" then
      local normalized = string.lower(service)
      if normalized ~= "" and normalized ~= "unknown" then
        return WEB_SERVICES[normalized] == true
      end
    end

    return WEB_PORTS[target.port] == true
  end,

  action = function(_target, _args)
    local response = sirius.call("http.get", "/")
    local findings = {}

    local marker = response.headers and response.headers["x-sirius-selftest"]
    if type(marker) == "table" and #marker > 0 then
      findings[1] = {
        id = "sirius-selftest-header",
        title = "Sirius Scribe selftest marker observed",
        severity = "info",
        evidence = "HTTP response included header x-sirius-selftest: " .. tostring(marker[1]),
        metadata = {
          selftest = true,
          header = "x-sirius-selftest",
          value = tostring(marker[1]),
        },
      }
    end

    return {
      verdict = "unknown",
      data = {
        selftest = true,
        http_status = response.status,
      },
      findings = findings,
    }
  end,
}
