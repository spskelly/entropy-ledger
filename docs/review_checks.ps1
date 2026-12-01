$ErrorActionPreference = 'Stop'

function Get-TinyHash {
    param([int]$Seed, [int]$InputValue)
    $value = 0
    foreach ($row in 0..1) {
        $bit = 0
        foreach ($column in 0..2) {
            $inputBit = ($InputValue -shr (2 - $column)) -band 1
            $seedBit = ($Seed -shr (3 - (2 + $row - $column))) -band 1
            $bit = $bit -bxor ($inputBit -band $seedBit)
        }
        $value = ($value -shl 1) -bor $bit
    }
    return $value
}

foreach ($difference in 1..7) {
    $counts = @(0, 0, 0, 0)
    foreach ($seed in 0..15) {
        $counts[(Get-TinyHash $seed $difference)]++
    }
    if (@($counts | Where-Object { $_ -ne 4 }).Count) {
        throw "Nonuniform difference: $difference"
    }
}

$pairCases = 0
foreach ($left in 0..7) {
    foreach ($right in 0..7) {
        if ($left -eq $right) { continue }
        $counts = New-Object int[] 16
        foreach ($seed in 0..15) {
            $leftHash = Get-TinyHash $seed $left
            $rightHash = Get-TinyHash $seed $right
            foreach ($mask in 0..3) {
                $pair = (($leftHash -bxor $mask) -shl 2) -bor ($rightHash -bxor $mask)
                $counts[$pair]++
            }
        }
        if (@($counts | Where-Object { $_ -ne 4 }).Count) {
            throw "Nonuniform tag pair: $left, $right"
        }
        $pairCases++
    }
}
if ((Get-TinyHash 11 6) -ne 2) { throw 'Hand vector mismatch' }
Write-Output "PASS: 7 differences; $pairCases ordered distinct pairs; n=3, t=2"

$senderPad = 0xA5
$receiverPad = $senderPad -bxor 1
$ciphertext = 0x41 -bxor $senderPad
$receivedPayload = $ciphertext -bxor $receiverPad
if ($receivedPayload -ne 0x40) { throw 'Pad corruption demonstration mismatch' }
Write-Output 'PASS: pad-only bit flip changes A to @; wire bytes and MAC inputs are unchanged'

[pscustomobject]@{
    BoundExponentR8 = [Math]::Log(16000000, 2) - 128
    BoundExponentR256 = [Math]::Log(512000000, 2) - 128
    VaultBytesPerEndpoint = 2L * 1000000 * 2112
    SecretBytesPerPayloadByte = 2112 / 1021
}
