Set-StrictMode -Version Latest

function Read-AsarEntries {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -lt 16) { return $null }
    try {
        $headerLength = [BitConverter]::ToUInt32($Bytes, 4)
        $headerAt = 8
        if ([uint64]$headerLength -gt [uint64]($Bytes.Length - $headerAt)) { return $null }
        $stringLength = [BitConverter]::ToUInt32($Bytes, $headerAt + 4)
        $jsonAt = $headerAt + 8
        if ([uint64]$stringLength -gt [uint64]($Bytes.Length - $jsonAt)) { return $null }
        $json = [Text.Encoding]::UTF8.GetString($Bytes, $jsonAt, [int]$stringLength)
        $dataAt = [int64]$headerAt + [int64]$headerLength
        if ($dataAt -gt $Bytes.Length) { return $null }
        $header = $json | ConvertFrom-Json
        if ($null -eq $header) { return $null }
        $entries = New-Object System.Collections.Generic.List[object]
        $walk = {
            param($node, [string]$prefix)
            foreach ($prop in $node.files.PSObject.Properties) {
                $name = $(if ($prefix) { "$prefix/$($prop.Name)" } else { $prop.Name })
                $value = $prop.Value
                if ($null -eq $value) { continue }
                $valueNames = @($value.PSObject.Properties.Name)
                if ($valueNames -contains 'files') {
                    & $walk $value $name
                    continue
                }
                if ($valueNames -notcontains 'size' -or $valueNames -notcontains 'offset') { continue }
                if ($null -eq $value.size -or $null -eq $value.offset) { continue }
                $size = [int]$value.size
                $offset = [int]$value.offset
                if ($size -lt 0 -or $offset -lt 0) { throw 'negative asar bounds' }
                if ([int64]$dataAt + [int64]$offset + [int64]$size -gt [int64]$Bytes.Length) { throw 'asar entry out of bounds' }
                $slice = New-Object byte[] $size
                [Array]::Copy($Bytes, [int]($dataAt + $offset), $slice, 0, $size)
                $entries.Add([pscustomobject]@{ Name = $name; Bytes = $slice })
            }
        }
        if (@($header.PSObject.Properties.Name) -contains 'files') { & $walk $header '' }
        return ,@($entries.ToArray())
    }
    catch {
        return $null
    }
}
