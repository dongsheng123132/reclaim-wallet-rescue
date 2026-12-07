// macOS 本地 OCR 桥 —— 用系统自带的 Vision.framework 把图片里的文字读出来。
//
// 为什么用 Vision（而不是 Tesseract / 云 OCR）：
//   1. 系统自带，零第三方依赖、零下载；
//   2. 完全本地，图片不出本机 —— 对一个"帮人找出截图里助记词"的工具，
//      把截图传去云 OCR 本身就是二次泄露（会审 R4 明确要求默认禁云 OCR）；
//   3. 对中英混排（中文备注 + 英文助记词）识别质量好于 Tesseract。
//
// 关键取舍：usesLanguageCorrection = false。
//   BIP39 助记词是标准英文单词，但不是句子。开着语言纠正，Vision 会把
//   "sausage" 改成更常见的词，导致助记词识别错误 —— 宁可原样输出。
//
// 用法：ocr-vision <图片路径> [更多路径...]
// 输出：JSON 数组，每项 { path, lines: [{ text, confidence }] }

import Foundation
import Vision
import AppKit

struct Line: Codable {
    let text: String
    let confidence: Float
}

struct FileResult: Codable {
    let path: String
    let lines: [Line]
    let error: String?
}

func ocrFile(_ path: String) -> FileResult {
    guard let img = NSImage(contentsOfFile: path) else {
        return FileResult(path: path, lines: [], error: "无法读取图片")
    }
    var rect = NSRect(origin: .zero, size: img.size)
    guard let cg = img.cgImage(forProposedRect: &rect, context: nil, hints: nil) else {
        return FileResult(path: path, lines: [], error: "无法转换为 CGImage")
    }

    let request = VNRecognizeTextRequest()
    request.recognitionLevel = .accurate
    request.usesLanguageCorrection = false
    request.recognitionLanguages = ["en-US", "zh-Hans"]

    let handler = VNImageRequestHandler(cgImage: cg, options: [:])
    do {
        try handler.perform([request])
    } catch {
        return FileResult(path: path, lines: [], error: "OCR 失败: \(error.localizedDescription)")
    }

    var lines: [Line] = []
    for obs in (request.results ?? []) {
        if let top = obs.topCandidates(1).first {
            lines.append(Line(text: top.string, confidence: top.confidence))
        }
    }
    return FileResult(path: path, lines: lines, error: nil)
}

let args = Array(CommandLine.arguments.dropFirst())
if args.isEmpty {
    FileHandle.standardError.write("用法: ocr-vision <图片路径> [更多...]\n".data(using: .utf8)!)
    exit(2)
}

var results: [FileResult] = []
for p in args {
    results.append(ocrFile(p))
}

let encoder = JSONEncoder()
encoder.outputFormatting = [.withoutEscapingSlashes]
if let data = try? encoder.encode(results) {
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write("\n".data(using: .utf8)!)
} else {
    FileHandle.standardError.write("JSON 编码失败\n".data(using: .utf8)!)
    exit(1)
}
