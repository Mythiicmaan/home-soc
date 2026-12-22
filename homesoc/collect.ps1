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
        if ($ex -is [System.Diagnostics.Eventing.Reader.EventLogNotFoundException]) { return 'missing' }
        $ex = $ex.InnerException
    }
    if ($err.FullyQualifiedErrorId -like '*UnauthorizedAccess*') { return 'unreadable' }
    if ($err.FullyQualifiedErrorId -like 'NoMatchingLogsFound*') { return 'missing' }
    return 'error'
}

# Get-WinEvent looks up a log's settings before it reads any events. For the
# Security log, Windows can refuse those settings to Event Log Readers while
# still letting them read the events. EventLogReader skips that lookup.
function Open-Log([string]$name, [string]$xpath) {
    $byName = [System.Diagnostics.Eventing.Reader.PathType]::LogName
    $query = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($name, $byName, $xpath)
    $query.ReverseDirection = $true
    return New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
}

$request = $env:HOMESOC_REQUEST | ConvertFrom-Json
$since = [DateTimeOffset]::FromUnixTimeMilliseconds([int64]$request.since_ms).UtcDateTime.ToString(
    'yyyy-MM-ddTHH:mm:ss.fffZ', [System.Globalization.CultureInfo]::InvariantCulture)
$results = New-Object System.Collections.Generic.List[object]

foreach ($log in @($request.logs)) {
    $entry = [ordered]@{
        name    = [string]$log.name
        state   = 'readable'
        error   = ''
        records = $null
        events  = @()
    }

    $settingsDenied = $false
    try {
        $info = Get-WinEvent -ListLog $log.name -ErrorAction Stop
        $entry.records = $info.RecordCount
        if (-not $info.IsEnabled) { $entry.state = 'disabled' }
    }
    catch {
        $state = Get-FailureState $_
        if ($state -eq 'unreadable') {
            # Only the settings are refused so far; the read below decides.
            $settingsDenied = $true
        }
        else {
            $entry.state = $state
            $entry.error = $_.Exception.Message
        }
    }

    $ids = @($log.ids | ForEach-Object { [int]$_ })
    if ($entry.state -eq 'readable' -and ($ids.Count -gt 0 -or $settingsDenied)) {
        $reader = $null
        try {
            if ($ids.Count -gt 0) {
                $anyId = ($ids | ForEach-Object { "EventID=$_" }) -join ' or '
                $reader = Open-Log $log.name "*[System[($anyId) and TimeCreated[@SystemTime>='$since']]]"
                $events = New-Object System.Collections.Generic.List[object]
                while ($null -ne ($record = $reader.ReadEvent())) {
                    $events.Add([ordered]@{
                        Log         = $record.LogName
                        Id          = $record.Id
                        RecordId    = $record.RecordId
                        TimeCreated = $record.TimeCreated.ToUniversalTime().ToString('o')
                        Provider    = $record.ProviderName
                        Xml         = $record.ToXml()
                    })
                    $record.Dispose()
                }
                $entry.events = $events.ToArray()
            }
            else {
                # No events wanted: opening the log is enough to see if it is readable.
                $reader = Open-Log $log.name '*'
            }
        }
        catch {
            $entry.state = Get-FailureState $_
            $entry.error = $_.Exception.Message
        }
        finally {
            if ($reader) { $reader.Dispose() }
        }
    }

    $results.Add([pscustomobject]$entry)
}

[pscustomobject]@{ version = 1; logs = $results.ToArray() } | ConvertTo-Json -Depth 6 -Compress
