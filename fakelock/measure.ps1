Add-Type -AssemblyName System.Drawing

function Measure-BrightBox {
    param(
        [string]$Path,
        [int]$X0, [int]$Y0, [int]$X1, [int]$Y1,
        [int]$Threshold = 200
    )
    $bmp = [System.Drawing.Bitmap]::FromFile($Path)
    $minX = 999999; $minY = 999999; $maxX = -1; $maxY = -1; $count = 0
    for ($y = $Y0; $y -lt $Y1; $y++) {
        for ($x = $X0; $x -lt $X1; $x++) {
            $c = $bmp.GetPixel($x, $y)
            if ($c.R -ge $Threshold -and $c.G -ge $Threshold -and $c.B -ge $Threshold) {
                if ($x -lt $minX) { $minX = $x }
                if ($x -gt $maxX) { $maxX = $x }
                if ($y -lt $minY) { $minY = $y }
                if ($y -gt $maxY) { $maxY = $y }
                $count++
            }
        }
    }
    $w = $bmp.Width; $h = $bmp.Height
    $bmp.Dispose()
    if ($count -eq 0) { return $null }
    return [pscustomobject]@{
        MinX = $minX; MinY = $minY; MaxX = $maxX; MaxY = $maxY
        W = $maxX - $minX + 1; H = $maxY - $minY + 1
        Pixels = $count; ImgW = $w; ImgH = $h
        Xpct = [math]::Round(100.0 * $minX / $w, 1)
        Ypct = [math]::Round(100.0 * $minY / $h, 1)
        Hpct = [math]::Round(100.0 * ($maxY - $minY + 1) / $h, 1)
    }
}

function AvgBrightness {
    param([string]$Path)
    $bmp = [System.Drawing.Bitmap]::FromFile($Path)
    $sum = 0.0; $n = 0
    for ($y = 0; $y -lt $bmp.Height; $y += 32) {
        for ($x = 0; $x -lt $bmp.Width; $x += 32) {
            $c = $bmp.GetPixel($x, $y)
            $sum += ($c.R + $c.G + $c.B) / 3.0; $n++
        }
    }
    $bmp.Dispose()
    if ($n -eq 0) { return 0 }
    return [math]::Round($sum / $n, 1)
}

$lock = 'C:\work\StealthIt\uac\fakelock\lock.png'
$pin  = 'C:\work\StealthIt\uac\fakelock\pin.png'

$b = [System.Drawing.Bitmap]::FromFile($lock)
"LOCK size: $($b.Width)x$($b.Height)"
$b.Dispose()

"=== clock area (left-bottom) ==="
Measure-BrightBox -Path $lock -X0 0 -Y0 430 -X1 900 -Y1 960 | Format-List

"=== top area (must be empty in Win11) ==="
$t = Measure-BrightBox -Path $lock -X0 0 -Y0 0 -X1 1920 -Y1 380
if ($t) { $t | Format-List } else { 'empty' }

"=== top-right corner (should be empty on lock screen) ==="
$tr = Measure-BrightBox -Path $lock -X0 1600 -Y0 0 -X1 1920 -Y1 200
if ($tr) { $tr | Format-List } else { 'empty' }

"=== bottom-right icons on LOCK (should be empty; icons belong to sign-in) ==="
$ic = Measure-BrightBox -Path $lock -X0 1600 -Y0 950 -X1 1920 -Y1 1080
if ($ic) { $ic | Format-List } else { 'empty' }

"=== brightness ==="
"lock avg: $(AvgBrightness -Path $lock)"
"pin  avg: $(AvgBrightness -Path $pin)"

$b2 = [System.Drawing.Bitmap]::FromFile($pin)
"PIN size: $($b2.Width)x$($b2.Height)"
$b2.Dispose()

"=== avatar zone (center-top of pin) ==="
$av = Measure-BrightBox -Path $pin -X0 700 -Y0 100 -X1 1220 -Y1 420 -Threshold 150
if ($av) { $av | Format-List } else { 'empty' }

"=== pin field zone (center) ==="
$pf = Measure-BrightBox -Path $pin -X0 600 -Y0 400 -X1 1320 -Y1 700 -Threshold 140
if ($pf) { $pf | Format-List } else { 'empty' }
