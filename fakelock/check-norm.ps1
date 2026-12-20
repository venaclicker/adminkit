Add-Type -AssemblyName System.Drawing

# Сравнение моего рендера 1920x1080 с эталоном 1280x720 по долям экрана.
# Ищем полосы яркого текста (как в image.jpg / image (1).jpg) и печатаем %.

function Bands {
    param([string]$Path,[int]$Threshold=200,[int]$MinCount=8)
    $b=[System.Drawing.Bitmap]::FromFile((Resolve-Path -LiteralPath $Path))
    $W=$b.Width; $H=$b.Height
    $rows=@()
    for($y=0;$y -lt $H;$y++){
        $c=0;$mn=99999;$mx=-1
        for($x=0;$x -lt $W;$x++){
            $p=$b.GetPixel($x,$y)
            if($p.R -ge $Threshold -and $p.G -ge $Threshold -and $p.B -ge $Threshold){
                $c++; if($x -lt $mn){$mn=$x}; if($x -gt $mx){$mx=$x}
            }
        }
        $rows += ,@($y,$c,$mn,$mx)
    }
    $b.Dispose()
    $bands=@(); $cur=$null
    foreach($r in $rows){
        if($r[1] -ge $MinCount){
            if(-not $cur){ $cur=@{Y0=$r[0];Y1=$r[0];MN=$r[2];MX=$r[3]} }
            else { $cur.Y1=$r[0]; if($r[2] -lt $cur.MN){$cur.MN=$r[2]}; if($r[3] -gt $cur.MX){$cur.MX=$r[3]} }
        } elseif($cur){
            if($cur.Y1-$cur.Y0 -ge 1){ $bands += $cur }
            $cur=$null
        }
    }
    if($cur){ $bands += $cur }
    foreach($bn in $bands){
        [pscustomobject]@{
            Y0=[math]::Round(100*$bn.Y0/$H,1)
            H =[math]::Round(100*($bn.Y1-$bn.Y0+1)/$H,1)
            X0=[math]::Round(100*$bn.MN/$W,1)
            W =[math]::Round(100*($bn.MX-$bn.MN+1)/$W,1)
            Xc=[math]::Round(100*($bn.MN+$bn.MX)/2.0/$W,1)
        }
    }
}

"### lock (мои 1920x1080) ###"
Bands -Path 'lock.png' -Threshold 170 -MinCount 10 | Format-Table -AutoSize
"### pin (мои 1920x1080) ###"
Bands -Path 'pin.png' -Threshold 170 -MinCount 10 | Format-Table -AutoSize
