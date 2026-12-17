Add-Type -AssemblyName System.Drawing

function Profile([string]$Path) {
    $b=[System.Drawing.Bitmap]::FromFile((Resolve-Path $Path))
    $W=$b.Width; $H=$b.Height
    # найдём полосы яркого текста (>=150) шириной минимум 3 строки
    $rows=@()
    for($y=0;$y -lt $H;$y++){
        $c=0; $mnx=99999; $mxx=-1
        for($x=0;$x -lt $W;$x+=1){
            $p=$b.GetPixel($x,$y)
            if($p.R -ge 150 -and $p.G -ge 150 -and $p.B -ge 150){ $c++; if($mnx -eq 99999){$mnx=$x}; $mxx=$x }
        }
        $rows += ,@($y,$c,$mnx,$mxx)
    }
    $b.Dispose()
    $bands=@(); $cur=$null
    foreach($r in $rows){
        if($r[1] -ge 5){
            if(-not $cur){ $cur=@{Y0=$r[0];Y1=$r[0];MN=$r[2];MX=$r[3]} }
            else { $cur.Y1=$r[0]; if($r[2] -lt $cur.MN){$cur.MN=$r[2]}; if($r[3] -gt $cur.MX){$cur.MX=$r[3]} }
        } elseif($cur){
            if($cur.Y1-$cur.Y0 -ge 2){ $bands += $cur }
            $cur=$null
        }
    }
    if($cur){ $bands += $cur }
    foreach($bn in $bands){
        [pscustomobject]@{
            Ref = $Path
            Y0pct=[math]::Round(100*$bn.Y0/$H,1)
            Hpct =[math]::Round(100*($bn.Y1-$bn.Y0+1)/$H,1)
            X0pct=[math]::Round(100*$bn.MN/$W,1)
            Wpct =[math]::Round(100*($bn.MX-$bn.MN+1)/$W,1)
            Xc   =[math]::Round(100*($bn.MN+$bn.MX)/2.0/$W,1)
        }
    }
}

"#### REAL LOCK ####"
Profile 'real-lock.png' | Format-Table -AutoSize
"#### MY LOCK ####"
Profile 'lock.png' | Format-Table -AutoSize
"#### REAL PIN ####"
Profile 'real-pin.png' | Format-Table -AutoSize
"#### MY PIN ####"
Profile 'pin.png' | Format-Table -AutoSize
