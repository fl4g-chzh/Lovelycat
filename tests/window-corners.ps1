param(
    [Parameter(Mandatory)][int]$ProcessId,
    [Parameter(Mandatory)][string]$Title,
    [Parameter(Mandatory)][ValidateSet('resize', 'maximized', 'restored')][string]$State,
    [string]$ScreenshotPath,
    [string]$SourcePng
)

$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class CornerProbe {
    [StructLayout(LayoutKind.Sequential)]
    public struct Rect { public int Left, Top, Right, Bottom; }
    [DllImport("user32")] public static extern IntPtr SetThreadDpiAwarenessContext(IntPtr context);
    [DllImport("user32", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string className, string title);
    [DllImport("user32")] public static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
    [DllImport("user32")] public static extern bool IsZoomed(IntPtr window);
    [DllImport("user32")] public static extern uint GetDpiForWindow(IntPtr window);
    [DllImport("user32")] public static extern bool GetWindowRect(IntPtr window, out Rect rect);
    [DllImport("user32")] public static extern bool SetWindowPos(IntPtr window, IntPtr after, int left, int top, int width, int height, uint flags);
    [DllImport("user32")] public static extern int GetWindowRgn(IntPtr window, IntPtr region);
    [DllImport("user32")] public static extern bool PrintWindow(IntPtr window, IntPtr deviceContext, uint flags);
    [DllImport("gdi32")] public static extern IntPtr CreateRectRgn(int left, int top, int right, int bottom);
    [DllImport("gdi32")] public static extern int GetRgnBox(IntPtr region, out Rect rect);
    [DllImport("gdi32")] public static extern bool PtInRegion(IntPtr region, int x, int y);
    [DllImport("gdi32")] public static extern bool DeleteObject(IntPtr handle);
}
'@

[void][CornerProbe]::SetThreadDpiAwarenessContext([IntPtr]::new(-4))
$window = [IntPtr]::Zero
do {
    $window = [CornerProbe]::FindWindowEx([IntPtr]::Zero, $window, [NullString]::Value, $Title)
    if ($window -eq [IntPtr]::Zero) { throw "No native window '$Title' in process $ProcessId" }
    $ownerId = [uint32]0
    [void][CornerProbe]::GetWindowThreadProcessId($window, [ref]$ownerId)
} until ($ownerId -eq $ProcessId)

function Get-Bounds {
    $rect = New-Object CornerProbe+Rect
    if (![CornerProbe]::GetWindowRect($window, [ref]$rect)) { throw 'GetWindowRect failed' }
    $rect
}

function Test-Outline([bool]$maximized) {
    if ([CornerProbe]::IsZoomed($window) -ne $maximized) { return $false }
    $rect = Get-Bounds
    $width = $rect.Right - $rect.Left
    $height = $rect.Bottom - $rect.Top
    $region = [CornerProbe]::CreateRectRgn(0, 0, 0, 0)
    if ($region -eq [IntPtr]::Zero) { throw 'CreateRectRgn failed' }
    try {
        $kind = [CornerProbe]::GetWindowRgn($window, $region)
        if ($kind -eq 0) { return $maximized }
        $box = New-Object CornerProbe+Rect
        [void][CornerProbe]::GetRgnBox($region, [ref]$box)
        if ($box.Left -ne 0 -or $box.Right -ne $width -or $box.Bottom -ne $height) { return $false }
        if ($maximized) { return $kind -eq 2 }
        if ($kind -ne 3) { return $false }
        $midX = [int]($width / 2)
        $midY = [int]($height / 2)
        $scale = [CornerProbe]::GetDpiForWindow($window) / 96
        foreach ($pointX in @(0, ($width - 1))) {
            foreach ($pointY in @(0, ($height - 1))) {
                if ([CornerProbe]::PtInRegion($region, $pointX, $pointY)) { return $false }
            }
            if (![CornerProbe]::PtInRegion($region, $pointX, $midY)) { return $false }
        }
        if ($Title -eq 'LovelyHashcat') {
            if ($box.Top -lt 0 -or $box.Top -gt [Math]::Ceiling(4 * $scale)) { return $false }
            foreach ($logicalY in @(0, 8, 38)) {
                if ([CornerProbe]::PtInRegion($region, $midX, [int][Math]::Round($logicalY * $scale))) { return $false }
            }
            if (![CornerProbe]::PtInRegion($region, $midX, [int][Math]::Round(42 * $scale))) { return $false }
            if (![CornerProbe]::PtInRegion($region, $midX, ($height - 1))) { return $false }
            $samples = @(
                @{ X = 28; Y = 8; Bottom = $false; Inside = $true },
                @{ X = 4; Y = 8; Bottom = $false; Inside = $false },
                @{ X = 100; Y = 8; Bottom = $false; Inside = $false },
                @{ X = 80; Y = 50; Bottom = $false; Inside = $true },
                @{ X = 10; Y = 10; Bottom = $true; Inside = $false },
                @{ X = 24; Y = 30; Bottom = $true; Inside = $true },
                @{ X = 80; Y = 2; Bottom = $true; Inside = $true }
            )
            foreach ($sample in $samples) {
                $sampleX = [int][Math]::Round($sample.X * $scale)
                $sampleY = [int][Math]::Round($sample.Y * $scale)
                if ($sample.Bottom) { $sampleY = $height - $sampleY }
                foreach ($pointX in @($sampleX, ($width - 1 - $sampleX))) {
                    if ([CornerProbe]::PtInRegion($region, $pointX, $sampleY) -ne $sample.Inside) { return $false }
                }
            }
            return $true
        }
        if ($box.Top -ne 0) { return $false }
        $radius = [int][Math]::Round(10 * $scale)
        foreach ($pointY in @(0, ($height - 1))) {
            if (![CornerProbe]::PtInRegion($region, $midX, $pointY)) { return $false }
            $cornerInset = [int][Math]::Floor($radius / 4)
            foreach ($pointX in @($cornerInset, ($width - 1 - $cornerInset))) {
                if ([CornerProbe]::PtInRegion($region, $pointX, $pointY)) { return $false }
            }
            foreach ($pointX in @($radius, ($width - 1 - $radius))) {
                if (![CornerProbe]::PtInRegion($region, $pointX, $pointY)) { return $false }
            }
        }
        return $true
    } finally {
        [void][CornerProbe]::DeleteObject($region)
    }
}

function Assert-Outline([bool]$maximized) {
    $deadline = [DateTime]::UtcNow.AddSeconds(3)
    do {
        if (Test-Outline $maximized) { return }
        Start-Sleep -Milliseconds 50
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Unexpected native outline on '$Title' ($State, maximized=$maximized)."
}

Assert-Outline ($State -eq 'maximized')
if ($State -eq 'resize') {
    $before = Get-Bounds
    $width = $before.Right - $before.Left
    $height = $before.Bottom - $before.Top
    try {
        if (![CornerProbe]::SetWindowPos($window, [IntPtr]::Zero, $before.Left + 2, $before.Top + 3, $width - 32, $height - 24, 20)) { throw 'Could not resize test window' }
        $after = Get-Bounds
        if (($after.Right - $after.Left) -eq $width -or ($after.Bottom - $after.Top) -eq $height) { throw 'Window size did not change in both axes' }
        Assert-Outline $false
    } finally {
        if (![CornerProbe]::SetWindowPos($window, [IntPtr]::Zero, $before.Left, $before.Top, $width, $height, 20)) { throw 'Could not restore test window bounds' }
    }
    Assert-Outline $false
}

if ($ScreenshotPath) {
    Add-Type -AssemblyName System.Drawing
    $bounds = Get-Bounds
    $imageWidth = $bounds.Right - $bounds.Left
    $imageHeight = $bounds.Bottom - $bounds.Top
    $sourceImage = $null
    $surface = $null
    $graphics = $null
    $clip = $null
    $region = [CornerProbe]::CreateRectRgn(0, 0, 0, 0)
    if ($region -eq [IntPtr]::Zero) { throw 'Could not allocate screenshot region' }
    try {
        $regionType = [CornerProbe]::GetWindowRgn($window, $region)
        if ($SourcePng) {
            $inputPath = (Resolve-Path -LiteralPath $SourcePng).ProviderPath
            if ($inputPath -eq [IO.Path]::GetFullPath($ScreenshotPath)) { throw 'Screenshot must have a different path from the source PNG' }
            $sourceImage = [Drawing.Image]::FromFile($inputPath)
            if ($sourceImage.Width -ne $imageWidth -or $sourceImage.Height -ne $imageHeight) {
                throw "Source PNG is $($sourceImage.Width)x$($sourceImage.Height), native window is $($imageWidth)x$($imageHeight). Clear WebView emulation before capture."
            }
        } else {
            $sourceImage = [Drawing.Bitmap]::new($imageWidth, $imageHeight, [Drawing.Imaging.PixelFormat]::Format24bppRgb)
            $captureGraphics = [Drawing.Graphics]::FromImage($sourceImage)
            try {
                $deviceContext = $captureGraphics.GetHdc()
                try {
                    if (![CornerProbe]::PrintWindow($window, $deviceContext, 2)) { throw 'PrintWindow failed; supply a WebView PNG with -SourcePng instead' }
                } finally { $captureGraphics.ReleaseHdc($deviceContext) }
            } finally { $captureGraphics.Dispose() }
        }
        $surface = [Drawing.Bitmap]::new($imageWidth, $imageHeight, [Drawing.Imaging.PixelFormat]::Format32bppArgb)
        $graphics = [Drawing.Graphics]::FromImage($surface)
        $graphics.Clear([Drawing.Color]::Transparent)
        $graphics.CompositingMode = [Drawing.Drawing2D.CompositingMode]::SourceCopy
        if ($regionType -ne 0) {
            $clip = [Drawing.Region]::FromHrgn($region)
            $graphics.SetClip($clip, [Drawing.Drawing2D.CombineMode]::Replace)
        } elseif ($State -ne 'maximized') {
            throw 'Restored window has no native region to capture'
        }
        $graphics.DrawImageUnscaled($sourceImage, 0, 0)
        $surface.Save([IO.Path]::GetFullPath($ScreenshotPath), [Drawing.Imaging.ImageFormat]::Png)
        [pscustomobject]@{ Screenshot = [IO.Path]::GetFullPath($ScreenshotPath); Width = $imageWidth; Height = $imageHeight; NativeRegion = $regionType } | ConvertTo-Json -Compress
    } finally {
        if ($clip) { $clip.Dispose() }
        if ($graphics) { $graphics.Dispose() }
        if ($surface) { $surface.Dispose() }
        if ($sourceImage) { $sourceImage.Dispose() }
        [void][CornerProbe]::DeleteObject($region)
    }
}
