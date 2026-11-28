$ErrorActionPreference = "Stop"
$Base = if ($env:BASE) { $env:BASE } else { "http://127.0.0.1:8000" }
$Failures = 0

function Send-LabRequest {
    param(
        [string]$Method = "GET",
        [string]$Url,
        [hashtable]$Headers = @{},
        [string]$Body = $null
    )

    $params = @{
        Uri             = $Url
        Method          = $Method
        Headers         = $Headers
        UseBasicParsing = $true
        TimeoutSec      = 10
        ErrorAction     = "Stop"
    }

    if ($null -ne $Body) {
        $params.ContentType = "application/json"
        $params.Body = $Body
    }

    try {
        $r = Invoke-WebRequest @params
        return [pscustomobject]@{ Status = [int]$r.StatusCode; Content = [string]$r.Content }
    }
    catch {
        $response = $_.Exception.Response
        if ($null -ne $response) {
            return [pscustomobject]@{ Status = [int]$response.StatusCode; Content = "" }
        }
        return [pscustomobject]@{ Status = 0; Content = $_.Exception.Message }
    }
}

function Expect-Status {
    param(
        [string]$Name,
        [int]$ExpectedStatus,
        [string]$Method = "GET",
        [string]$Path,
        [hashtable]$Headers = @{},
        [string]$Body = $null
    )

    $result = Send-LabRequest -Method $Method -Url "$Base$Path" -Headers $Headers -Body $Body
    if ($result.Status -eq $ExpectedStatus) {
        Write-Host "PASS $Name ($($result.Status))" -ForegroundColor Green
    }
    else {
        Write-Host "FAIL $Name expected $ExpectedStatus got $($result.Status)" -ForegroundColor Red
        $script:Failures++
    }
}

Write-Host "`nVulnPay fixed-mode verification" -ForegroundColor Cyan
Write-Host "Target: $Base`n"

$login = Send-LabRequest -Method "POST" -Url "$Base/api/v1/auth/login" -Body '{"username":"alice","password":"Alice123!"}'
if ($login.Status -ne 200) {
    Write-Host "FATAL: Alice login failed ($($login.Status))" -ForegroundColor Red
    exit 2
}
$token = ($login.Content | ConvertFrom-Json).access_token
$auth = @{ Authorization = "Bearer $token" }

Expect-Status "API1-foreign-order" 403 -Path "/api/v1/orders/2" -Headers $auth
Expect-Status "API2-uniform-login" 401 -Method "POST" -Path "/api/v1/auth/login" -Body '{"username":"nobody","password":"x"}'
Expect-Status "API3-mass-assignment" 422 -Method "PUT" -Path "/api/v1/users/me" -Headers $auth -Body '{"is_admin":true}'
Expect-Status "API4-pagination-cap" 422 -Path "/api/v1/products?limit=5000"
Expect-Status "API5-admin-route" 403 -Path "/api/v1/admin/users" -Headers $auth
Expect-Status "API6-self-referral" 400 -Method "POST" -Path "/api/v1/referrals/claim" -Headers $auth -Body '{"code":"ALICE1"}'
Expect-Status "API7-SSRF-secrets" 400 -Method "POST" -Path "/api/v1/profile/avatar-from-url" -Headers $auth -Body '{"url":"http://partner:9000/internal/secrets"}'
Expect-Status "API7-SSRF-traversal" 400 -Method "POST" -Path "/api/v1/profile/avatar-from-url" -Headers $auth -Body '{"url":"http://partner:9000/rates/../internal/secrets"}'
Expect-Status "API8-debug" 404 -Path "/debug/env"
Expect-Status "API9-legacy" 404 -Path "/api/v0/users"
Expect-Status "API10-forged-credit" 422 -Method "POST" -Path "/api/v1/partner/verify-credit" -Headers $auth -Body '{"is_verified":true,"amount":10}'

Write-Host "`nFailures: $Failures" -ForegroundColor Cyan
if ($Failures -gt 0) { exit 1 }
Write-Host "All fixed-mode checks passed." -ForegroundColor Green
exit 0
