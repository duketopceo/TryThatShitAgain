Set-StrictMode -Version Latest

function Read-AsarEntries {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -lt 16) { return $null }
    $headerLength = [BitConverter]::ToUInt32($Bytes, 4)
    $headerAt = 8
    if ($headerAt + $headerLength -gt $Bytes.Length) { return $null }
    $stringLength = [BitConverter]::ToUInt32($Bytes, $headerAt + 4)
    $jsonAt = $headerAt + 8
    if ($jsonAt + $stringLength -gt $Bytes.Length) { return $null }
    $json = [Text.Encoding]::UTF8.GetString($Bytes, $jsonAt, [int]$stringLength)
    $dataAt = $headerAt + [int]$headerLength
    $header = $json | ConvertFrom-Json
    $entries = @()
    $walk = {
        param($node, [string]$prefix)
        foreach ($prop in $node.files.PSObject.Properties) {
            $name = $(if ($prefix) { "$prefix/$($prop.Name)" } else { $prop.Name })
            $value = $prop.Value
            if ($value.PSObject.Properties.Name -contains 'files') {
                & $walk $value $name
            }
            else {
                $size = [int]$value.size
                $offset = [int]$value.offset
                $slice = New-Object byte[] $size
                [Array]::Copy($Bytes, $dataAt + $offset, $slice, 0, $size)
                $script:AsarEntries += [pscustomobject]@{ Name = $name; Bytes = $slice }
            }
        }
    }
    $script:AsarEntries = @()
    if ($header.PSObject.Properties.Name -contains 'files') { & $walk $header '' }
    return ,@($script:AsarEntries)
}
