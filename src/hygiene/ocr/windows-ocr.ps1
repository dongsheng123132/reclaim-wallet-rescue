param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Paths)

# windows-ocr.ps1 —— Windows 自带 OCR（Windows.Media.Ocr）桥，供 Reclaim 的 scan-images / photos 使用。
#
# 用法（由 Node 端 ocrWindows.ts 调用，也可单独跑）：
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File windows-ocr.ps1 <图片1> <图片2> ...
#
# 输出：stdout 只出 JSON（UTF-8 无 BOM）。每个文件一项：
#   { "path": "...", "lines": [ { "text": "...", "confidence": null } ], "error": null }
# 失败的文件不抛异常，error 里写原因 —— 上层靠它把"没扫成"与"没发现"区分开。
#
# 说明：WinRT 的 OcrWord/OcrLine 不暴露识别置信度，因此 confidence 一律为 null（诚实为空，不编数）。

$ErrorActionPreference = 'Stop'

function Write-JsonAndExit($obj) {
  $json = ConvertTo-Json -InputObject $obj -Depth 6
  if ([string]::IsNullOrWhiteSpace($json)) { $json = '[]' }
  $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($json)
  $stdout = [Console]::OpenStandardOutput()
  $stdout.Write($bytes, 0, $bytes.Length)
  $stdout.Flush()
  exit 0
}

$results = New-Object System.Collections.ArrayList

function Add-ErrorResult($path, $msg) {
  [void]$results.Add([pscustomobject]@{ path = $path; lines = @(); error = $msg })
}

if (-not $Paths -or $Paths.Count -eq 0) { Write-JsonAndExit '[]' }

try {
  Add-Type -AssemblyName System.Runtime.WindowsRuntime
  $null = [Windows.Storage.StorageFile, Windows.Storage, ContentType = WindowsRuntime]
  $null = [Windows.Storage.Streams.IRandomAccessStream, Windows.Storage.Streams, ContentType = WindowsRuntime]
  $null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics, ContentType = WindowsRuntime]
  $null = [Windows.Graphics.Imaging.SoftwareBitmap, Windows.Graphics, ContentType = WindowsRuntime]
  $null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType = WindowsRuntime]
  $null = [Windows.Media.Ocr.OcrResult, Windows.Foundation, ContentType = WindowsRuntime]
  $null = [Windows.Globalization.Language, Windows.Globalization, ContentType = WindowsRuntime]

  $asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
      $_.Name -eq 'AsTask' -and
      $_.GetParameters().Count -eq 1 -and
      $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
    })[0]
  if (-not $asTaskGeneric) { throw '找不到 System.Runtime.WindowsRuntime 的 AsTask 异步桥' }

  function Await($WinRtTask, $ResultType) {
    $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
    $netTask = $asTask.Invoke($null, @($WinRtTask))
    $netTask.Wait(-1) | Out-Null
    $netTask.Result
  }

  # 引擎选择：优先英文（BIP39 助记词只认英文字母），其次用户语言，最后任意可用语言包。
  # 英文引擎会忽略中文标注、只吐英文片段 —— 对助记词截图恰好是我们要的。
  $engine = $null
  $langs = [Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages
  foreach ($l in $langs) {
    if ($l.LanguageTag -like 'en*') {
      $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($l)
      if ($engine) { break }
    }
  }
  if (-not $engine) { $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages() }
  if (-not $engine) {
    foreach ($l in $langs) {
      $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($l)
      if ($engine) { break }
    }
  }
  if (-not $engine) {
    throw '没有可用的 OCR 语言包。请到 设置 → 时间和语言 → 语言，给中文/英文添加“光学字符识别”可选功能后重试'
  }
} catch {
  $msg = '初始化 Windows OCR 失败: ' + $_.Exception.Message
  foreach ($p in $Paths) { Add-ErrorResult $p $msg }
  Write-JsonAndExit $results.ToArray()
}

foreach ($raw in $Paths) {
  try {
    $full = [System.IO.Path]::GetFullPath($raw)
    if (-not [System.IO.File]::Exists($full)) { throw '文件不存在' }

    $file = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync($full)) ([Windows.Storage.StorageFile])
    $stream = Await ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
    try {
      $decoder = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
      $bitmap = Await ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
      try {
        $ocr = Await ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
        $lines = New-Object System.Collections.ArrayList
        foreach ($line in $ocr.Lines) {
          [void]$lines.Add([pscustomobject]@{ text = $line.Text; confidence = $null })
        }
        [void]$results.Add([pscustomobject]@{ path = $raw; lines = $lines.ToArray(); error = $null })
      } finally {
        if ($bitmap) { $bitmap.Dispose() }
      }
    } finally {
      if ($stream) { $stream.Dispose() }
    }
  } catch {
    Add-ErrorResult $raw $_.Exception.Message
  }
}

Write-JsonAndExit $results.ToArray()
