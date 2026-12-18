# HomeSOC collector.
# Reads the requested Windows event logs as the current (unelevated) user and
# prints one JSON document to stdout. It never writes, clears or changes a log.
#
# Input: the HOMESOC_REQUEST environment variable, JSON like
#   {"since_ms": 1766037600000, "logs": [{"name": "System", "ids": [7045, 104]}]}
# Output: {"version": 1, "logs": [{"name", "state", "error", "records", "events": [...]}]}
#   state is readable | unreadable | disabled | missing | error
#   each event has Log, Id, RecordId, TimeCreated (UTC, ISO 8601), Provider, Xml

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)

function Get-FailureState($err) {
    $ex = $err.Exception
    while ($ex) {
        if ($ex -is [System.UnauthorizedAccessException]) { return 'unreadable' }
        $ex = $ex.InnerException
    }
    if ($err.FullyQualifiedErrorId -like '*UnauthorizedAccess*') { return 'unreadable' }
    if ($err.FullyQualifiedErrorId -like 'NoMatchingLogsFound*') { return 'missing' }
    return 'error'
}

$request = $env:HOMESOC_REQUEST | ConvertFrom-Json
$since = [DateTimeOffset]::FromUnixTimeMilliseconds([int64]$request.since_ms).LocalDateTime
$results = New-Object System.Collections.Generic.List[object]

foreach ($log in @($request.logs)) {
    $entry = [ordered]@{
        name    = [string]$log.name
        state   = 'readable'
        error   = ''
        records = $null
        events  = @()
    }

    try {
        $info = Get-WinEvent -ListLog $log.name -ErrorAction Stop
        $entry.records = $info.RecordCount
        if (-not $info.IsEnabled) { $entry.state = 'disabled' }
    }
    catch {
        $entry.state = Get-FailureState $_
        $entry.error = $_.Exception.Message
    }

    $ids = @($log.ids | ForEach-Object { [int]$_ })
    if ($entry.state -eq 'readable' -and $ids.Count -gt 0) {
        try {
            $filter = @{ LogName = [string]$log.name; StartTime = $since; Id = $ids }
            $found = Get-WinEvent -FilterHashtable $filter -ErrorAction Stop
            $entry.events = @($found | ForEach-Object {
                [ordered]@{
                    Log         = $_.LogName
                    Id          = $_.Id
                    RecordId    = $_.RecordId
                    TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o')
                    Provider    = $_.ProviderName
                    Xml         = $_.ToXml()
                }
            })
        }
        catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
                # Nothing new in this window: not an error.
            }
            else {
                $entry.state = Get-FailureState $_
                $entry.error = $_.Exception.Message
            }
        }
    }

    $results.Add([pscustomobject]$entry)
}

[pscustomobject]@{ version = 1; logs = $results.ToArray() } | ConvertTo-Json -Depth 6 -Compress
