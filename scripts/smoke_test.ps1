
$ErrorActionPreference = "Stop"
$Base = "http://127.0.0.1:8000"
$Failures = 0

function Send-LabRequest {
    param(
        [string]$Method = "GET",
        [string]$Url,
        [hashtable]$Headers = @{},
        [string]$Body = $null
    )

    $params = @{
        Uri                = $Url
        Method             = $Method
        Headers            = $Headers
        UseBasicParsing    = $true
        TimeoutSec         = 10
        ErrorAction        = "Stop"
    }

    if ($null -ne $Body) {
        $params.ContentType = "application/json"
        $params.Body = $Body
    }

    try {
        $r = Invoke-WebRequest @params
        return [pscustomobject]@{
            Status = [int]$r.StatusCode
            Content = [string]$r.Content
        }
    }
    catch {
        $response = $_.Exception.Response

        if ($null -ne $response) {
            $status = [int]$response.StatusCode
            $content = ""

            try {
                $stream = $response.GetResponseStream()
                if ($null -ne $stream) {
                    $reader = [System.IO.StreamReader]::new($stream)
                    $content = $reader.ReadToEnd()
                    $reader.Dispose()
                }
            } catch {}

            return [pscustomobject]@{
                Status = $status
                Content = $content
            }
        }

        return [pscustomobject]@{
            Status = 0
            Content = $_.Exception.Message
        }
    }
}

function Check-Endpoint {
    param(
        [string]$Name,
        [string]$Method = "GET",
        [string]$Path,
        [hashtable]$Headers = @{},
        [string]$Body = $null
    )

    $result = Send-LabRequest -Method $Method `
        -Url "$Base$Path" -Headers $Headers -Body $Body

    if ($result.Status -ge 200 -and $result.Status -lt 300) {
        Write-Host "PASS $Name ($($result.Status))" -ForegroundColor Green
    }
    else {
        Write-Host "FAIL $Name ($($result.Status))" -ForegroundColor Red
        $script:Failures++
    }

    return $result
}

Write-Host "`nVulnPay smoke test" -ForegroundColor Cyan
Write-Host "Target: $Base`n"

# Obtain Alice's seeded account token.
$loginBody = @{
    username = "alice"
    password = "Alice123!"
} | ConvertTo-Json -Compress

$login = Send-LabRequest -Method "POST" `
    -Url "$Base/api/v1/auth/login" -Body $loginBody

if ($login.Status -lt 200 -or $login.Status -ge 300) {
    Write-Host "FATAL: Alice login failed ($($login.Status))" -ForegroundColor Red
    exit 2
}

$loginData = $login.Content | ConvertFrom-Json
$token = $loginData.access_token

if ([string]::IsNullOrWhiteSpace($token)) {
    Write-Host "FATAL: Login response has no access_token" -ForegroundColor Red
    exit 2
}

$auth = @{ Authorization = "Bearer $token" }

# API1 — BOLA
Check-Endpoint "API1-BOLA" -Path "/api/v1/orders/2" -Headers $auth | Out-Null

# API2 — Broken Authentication / username enumeration
$unknown = Send-LabRequest -Method POST `
    -Url "$Base/api/v1/auth/login" `
    -Body '{"username":"nobody","password":"x"}'

$wrongPassword = Send-LabRequest -Method POST `
    -Url "$Base/api/v1/auth/login" `
    -Body '{"username":"alice","password":"x"}'

if ($unknown.Content -ne $wrongPassword.Content) {
    Write-Host "PASS API2-auth-enumeration (distinct errors)" -ForegroundColor Green
}
else {
    Write-Host "FAIL API2-auth-enumeration (responses identical)" -ForegroundColor Red
    $Failures++
}

# API3 — Excessive data exposure
Check-Endpoint "API3-property-leak" -Path "/api/v1/users/1" -Headers $auth | Out-Null

# API4 — Unrestricted resource consumption
Check-Endpoint "API4-pagination" -Path "/api/v1/products?limit=5000" | Out-Null

# API5 — Broken function-level authorization
Check-Endpoint "API5-BFLA" -Path "/api/v1/admin/users" -Headers $auth | Out-Null

# API6 — Sensitive business flows
Check-Endpoint "API6-coupon" -Method POST `
    -Path "/api/v1/coupons/redeem" -Headers $auth `
    -Body '{"code":"WELCOME100"}' | Out-Null

# API7 — SSRF against the simulated lab partner service
Check-Endpoint "API7-SSRF" -Method POST `
    -Path "/api/v1/profile/avatar-from-url" -Headers $auth `
    -Body '{"url":"http://partner:9000/internal/secrets"}' | Out-Null

# API8 — Security misconfiguration
Check-Endpoint "API8-debug" -Path "/debug/env" | Out-Null

# API9 — Improper inventory management
Check-Endpoint "API9-inventory" -Path "/api/v0/users" | Out-Null

# API10 — Unsafe consumption of partner data
Check-Endpoint "API10-partner-trust" -Method POST `
    -Path "/api/v1/partner/verify-credit" -Headers $auth `
    -Body '{"is_verified":true,"amount":10}' | Out-Null

Write-Host "`nFailures: $Failures" -ForegroundColor Cyan

if ($Failures -gt 0) {
    exit 1
}

Write-Host "All endpoint smoke checks passed." -ForegroundColor Green
exit 0
