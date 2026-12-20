# OWASP ZAP Baseline DAST Scan against TRACE API (Phase 9)
param(
    [string]$TargetUrl = "http://host.docker.internal:8000",
    [string]$ReportFile = "zap-baseline-report.html"
)

docker run --rm `
    -v "${PWD}:/zap/wrk:rw" `
    ghcr.io/zaproxy/zaproxy:stable `
    zap-baseline.py -t $TargetUrl -r $ReportFile -I
