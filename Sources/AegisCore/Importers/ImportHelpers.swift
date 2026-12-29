// SPDX-License-Identifier: GPL-3.0-only
//
// ImportHelpers.swift
// AegisCore
//
// Helper parsers ported from Aegis:
// - PreferenceParser (Android SharedPreferences XML <map><string name="...">)
// - SerializedHashMapParser (Java ObjectInputStream HashMap format for FreeOTP v2)
// - ASN1NonceParser (ASN.1 DER OCTET STRING extraction for FreeOTP v2 mParameters)
// - SqliteReader (read-only SQLite3 reader for Google/MS/Stratum exports)

import Foundation
import SQLite3

/// Android SharedPreferences XML `<map>` string entry parser matching `util/PreferenceParser.java`.
public enum PreferenceParser {
    public struct XmlEntry: Equatable {
        public let name: String
        public let value: String

        public init(name: String, value: String) {
            self.name = name
            self.value = value
        }
    }

    /// Parses all `<string name="...">value</string>` entries inside a `<map>` XML document.
    public static func parse(data: Data) throws -> [XmlEntry] {
        let delegate = ParserDelegate()
        let parser = XMLParser(data: data)
        parser.delegate = delegate
        parser.shouldProcessNamespaces = false
        guard parser.parse() else {
            throw DatabaseImporterError.generic(parser.parserError?.localizedDescription ?? "Malformed preference XML")
        }
        return delegate.entries
    }

    public static func parse(string: String) throws -> [XmlEntry] {
        try parse(data: Data(string.utf8))
    }

    private final class ParserDelegate: NSObject, XMLParserDelegate {
        var entries: [XmlEntry] = []
        private var currentName: String?
        private var currentText = ""
        private var inStringElement = false

        func parser(
            _ parser: XMLParser,
            didStartElement elementName: String,
            namespaceURI: String?,
            qualifiedName qName: String?,
            attributes attributeDict: [String: String] = [:]
        ) {
            if elementName == "string", !inStringElement {
                currentName = attributeDict["name"]
                currentText = ""
                inStringElement = true
            }
        }

        func parser(_ parser: XMLParser, foundCharacters string: String) {
            if inStringElement {
                currentText += string
            }
        }

        func parser(
            _ parser: XMLParser,
            didEndElement elementName: String,
            namespaceURI: String?,
            qualifiedName qName: String?
        ) {
            if elementName == "string", inStringElement {
                if let name = currentName {
                    entries.append(XmlEntry(name: name, value: currentText))
                }
                inStringElement = false
                currentName = nil
                currentText = ""
            }
        }
    }
}

/// Java `java.io.ObjectOutputStream` serialized `HashMap<String,String>` reader
/// matching `FreeOtpImporter.SerializedHashMapParser`.
public enum SerializedHashMapParser {
    public struct ParseError: Error, LocalizedError {
        public let message: String
        public var errorDescription: String? { message }
    }

    public static let magic: UInt16 = 0xACED
    private static let expectedVersion: UInt16 = 5
    private static let expectedSerialVersionUID: Int64 = 362498820763181265
    private static let tcNull: UInt8 = 0x70
    private static let tcClassDesc: UInt8 = 0x72
    private static let tcObject: UInt8 = 0x73
    private static let tcString: UInt8 = 0x74

    public static func parse(_ data: Data) throws -> [String: String] {
        let reader = ByteReader(data: data)
        let m = try reader.readUInt16BE()
        let ver = try reader.readUInt16BE()
        guard m == magic, ver == expectedVersion else {
            throw ParseError(message: "Not a serialized Java Object")
        }
        let b1 = try reader.readUInt8()
        guard b1 == tcObject else {
            throw ParseError(message: "Expected TC_OBJECT, found \(b1)")
        }
        let b2 = try reader.readUInt8()
        guard b2 == tcClassDesc else {
            throw ParseError(message: "Expected TC_CLASSDESC, found \(b2)")
        }
        try parseClassDescriptor(reader)

        _ = try reader.readInt32BE() // capacity
        let size = Int(try reader.readInt32BE())
        var map: [String: String] = [:]
        for _ in 0..<size {
            let key = try parseStringObject(reader)
            let value = try parseStringObject(reader)
            map[key] = value
        }
        return map
    }

    private static func parseClassDescriptor(_ reader: ByteReader) throws {
        let className = try parseUTF(reader)
        guard className == "java.util.HashMap" else {
            throw ParseError(message: "Unexpected class name: \(className)")
        }
        let uid = try reader.readInt64BE()
        guard uid == expectedSerialVersionUID else {
            throw ParseError(message: "Unexpected serial version UID: \(uid)")
        }
        let fieldDescriptor = try reader.readUInt8()
        if fieldDescriptor == tcNull {
            return
        }
        let fieldCount = Int(try reader.readUInt16BE())
        var totalFieldSkip = 0
        for _ in 0..<fieldCount {
            let fieldType = Character(UnicodeScalar(try reader.readUInt8()))
            _ = try parseUTF(reader)
            switch fieldType {
            case "F", "I":
                totalFieldSkip += 4
            default:
                throw ParseError(message: "Unexpected field type: \(fieldType)")
            }
        }
        try reader.skip(totalFieldSkip)
        try reader.skip(4)
    }

    private static func parseStringObject(_ reader: ByteReader) throws -> String {
        let objectType = try reader.readUInt8()
        guard objectType == tcString else {
            throw ParseError(message: "Expected a string object, found: \(objectType)")
        }
        let length = Int(try reader.readUInt16BE())
        let bytes = try reader.readBytes(length)
        return String(data: bytes, encoding: .utf8) ?? ""
    }

    private static func parseUTF(_ reader: ByteReader) throws -> String {
        let length = Int(try reader.readUInt16BE())
        let bytes = try reader.readBytes(length)
        return String(data: bytes, encoding: .utf8) ?? ""
    }
}

private final class ByteReader {
    private let bytes: [UInt8]
    private var offset = 0

    init(data: Data) {
        self.bytes = [UInt8](data)
    }

    var remaining: Int { bytes.count - offset }

    func readUInt8() throws -> UInt8 {
        guard offset < bytes.count else { throw SerializedHashMapParser.ParseError(message: "Unexpected EOF") }
        let v = bytes[offset]
        offset += 1
        return v
    }

    func readUInt16BE() throws -> UInt16 {
        guard offset + 2 <= bytes.count else { throw SerializedHashMapParser.ParseError(message: "Unexpected EOF") }
        let v = (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
        offset += 2
        return v
    }

    func readInt32BE() throws -> Int32 {
        guard offset + 4 <= bytes.count else { throw SerializedHashMapParser.ParseError(message: "Unexpected EOF") }
        let v = (Int32(bytes[offset]) << 24)
            | (Int32(bytes[offset + 1]) << 16)
            | (Int32(bytes[offset + 2]) << 8)
            | Int32(bytes[offset + 3])
        offset += 4
        return v
    }

    func readInt64BE() throws -> Int64 {
        guard offset + 8 <= bytes.count else { throw SerializedHashMapParser.ParseError(message: "Unexpected EOF") }
        var v: Int64 = 0
        for i in 0..<8 {
            v = (v << 8) | Int64(bytes[offset + i])
        }
        offset += 8
        return v
    }

    func readBytes(_ length: Int) throws -> Data {
        guard length >= 0, offset + length <= bytes.count else {
            throw SerializedHashMapParser.ParseError(message: "Unexpected EOF")
        }
        let slice = Data(bytes[offset..<(offset + length)])
        offset += length
        return slice
    }

    func skip(_ count: Int) throws {
        guard count >= 0, offset + count <= bytes.count else {
            throw SerializedHashMapParser.ParseError(message: "Unexpected EOF")
        }
        offset += count
    }
}

/// Minimal ASN.1 DER parser extracting the first OCTET STRING from a BouncyCastle `GCMParameterSpec`
/// serialized `mParameters` byte array (matches `FreeOtpImporter.parseNonce`).
public enum ASN1Parser {
    public enum ASN1Error: Error, LocalizedError {
        case invalidData
        case nonceNotFound
        public var errorDescription: String? {
            switch self {
            case .invalidData: return "Invalid ASN.1 DER encoding"
            case .nonceNotFound: return "Unable to find nonce in parameters"
            }
        }
    }

    public static func parseNonce(from data: Data) throws -> Data {
        let bytes = [UInt8](data)
        guard !bytes.isEmpty else { throw ASN1Error.invalidData }

        // If top-level TLV is OCTET STRING (tag 0x04)
        if bytes[0] == 0x04 {
            let (value, _) = try readTLV(bytes, offset: 0)
            return value
        }

        // If top-level TLV is SEQUENCE (tag 0x30), iterate children for first OCTET STRING
        if bytes[0] == 0x30 {
            let (seqBody, _) = try readTLV(bytes, offset: 0)
            var pos = 0
            let bodyBytes = [UInt8](seqBody)
            while pos < bodyBytes.count {
                let tag = bodyBytes[pos]
                let (val, nextPos) = try readTLV(bodyBytes, offset: pos)
                if tag == 0x04 {
                    return val
                }
                pos = nextPos
            }
        }

        throw ASN1Error.nonceNotFound
    }

    private static func readTLV(_ bytes: [UInt8], offset: Int) throws -> (Data, Int) {
        guard offset + 2 <= bytes.count else { throw ASN1Error.invalidData }
        // offset + 1 is tag, offset + 2 is length
        let lenByte = bytes[offset + 1]
        var contentStart = offset + 2
        var contentLen = 0
        if (lenByte & 0x80) == 0 {
            contentLen = Int(lenByte)
        } else {
            let numBytes = Int(lenByte & 0x7F)
            guard numBytes > 0, contentStart + numBytes <= bytes.count else {
                throw ASN1Error.invalidData
            }
            for i in 0..<numBytes {
                contentLen = (contentLen << 8) | Int(bytes[contentStart + i])
            }
            contentStart += numBytes
        }
        guard contentStart + contentLen <= bytes.count else {
            throw ASN1Error.invalidData
        }
        let value = Data(bytes[contentStart..<(contentStart + contentLen)])
        return (value, contentStart + contentLen)
    }
}

/// Simple read-only SQLite wrapper executing `SELECT * FROM <table>` (matches `SqlImporterHelper`).
public enum SqliteReader {
    public struct Row {
        public let values: [String: Any?]
    }

    public static func readTable(from fileURL: URL, table: String) throws -> [Row] {
        var db: OpaquePointer?
        let path = fileURL.path
        let openResult = sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, nil)
        guard openResult == SQLITE_OK, let database = db else {
            let msg = db.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "Unable to open database"
            if let d = db { sqlite3_close(d) }
            throw DatabaseImporterError.generic("SQLite open failed: \(msg)")
        }
        defer { sqlite3_close(database) }

        // Validate table identifier against safe characters
        let safeTable = table.filter { $0.isLetter || $0.isNumber || $0 == "_" }
        guard safeTable == table, !safeTable.isEmpty else {
            throw DatabaseImporterError.generic("Invalid SQL table name: \(table)")
        }

        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(database, "SELECT * FROM \(safeTable)", -1, &stmt, nil) == SQLITE_OK, let statement = stmt else {
            let msg = String(cString: sqlite3_errmsg(database))
            throw DatabaseImporterError.generic("SQLite query failed: \(msg)")
        }
        defer { sqlite3_finalize(statement) }

        var rows: [Row] = []
        let colCount = Int(sqlite3_column_count(statement))
        var colNames: [String] = []
        for i in 0..<colCount {
            if let cName = sqlite3_column_name(statement, Int32(i)) {
                colNames.append(String(cString: cName))
            } else {
                colNames.append("col_\(i)")
            }
        }

        while sqlite3_step(statement) == SQLITE_ROW {
            var dict: [String: Any?] = [:]
            for i in 0..<colCount {
                let colIdx = Int32(i)
                let type = sqlite3_column_type(statement, colIdx)
                let name = colNames[i]
                switch type {
                case SQLITE_INTEGER:
                    dict[name] = Int64(sqlite3_column_int64(statement, colIdx))
                case SQLITE_FLOAT:
                    dict[name] = sqlite3_column_double(statement, colIdx)
                case SQLITE_TEXT:
                    if let text = sqlite3_column_text(statement, colIdx) {
                        dict[name] = String(cString: text)
                    } else {
                        dict[name] = nil
                    }
                case SQLITE_BLOB:
                    if let blob = sqlite3_column_blob(statement, colIdx) {
                        let count = Int(sqlite3_column_bytes(statement, colIdx))
                        dict[name] = Data(bytes: blob, count: count)
                    } else {
                        dict[name] = Data()
                    }
                default:
                    dict[name] = nil
                }
            }
            rows.append(Row(values: dict))
        }
        return rows
    }

    public static func string(_ row: Row, _ column: String, default def: String = "") -> String {
        if let val = row.values[column] ?? nil {
            if let s = val as? String { return s }
            if let n = val as? Int64 { return String(n) }
        }
        return def
    }

    public static func int(_ row: Row, _ column: String, default def: Int = 0) -> Int {
        if let val = row.values[column] ?? nil {
            if let n = val as? Int64 { return Int(n) }
            if let s = val as? String, let n = Int(s) { return n }
        }
        return def
    }

    public static func int64(_ row: Row, _ column: String, default def: Int64 = 0) -> Int64 {
        if let val = row.values[column] ?? nil {
            if let n = val as? Int64 { return n }
            if let s = val as? String, let n = Int64(s) { return n }
        }
        return def
    }
}

/// Minimal RFC 4180 CSV parser for Bitwarden CSV export import.
public enum CsvParser {
    public static func parse(_ input: String) -> [[String]] {
        var rows: [[String]] = []
        var row: [String] = []
        var field = ""
        var inQuotes = false
        let chars = Array(input)
        var i = 0

        while i < chars.count {
            let ch = chars[i]
            if inQuotes {
                if ch == "\"" {
                    if i + 1 < chars.count && chars[i + 1] == "\"" {
                        field.append("\"")
                        i += 2
                        continue
                    } else {
                        inQuotes = false
                        i += 1
                        continue
                    }
                } else {
                    field.append(ch)
                    i += 1
                    continue
                }
            } else {
                if ch == "\"" {
                    inQuotes = true
                    i += 1
                    continue
                } else if ch == "," {
                    row.append(field)
                    field = ""
                    i += 1
                    continue
                } else if ch == "\r" {
                    if i + 1 < chars.count && chars[i + 1] == "\n" {
                        i += 1
                    }
                    row.append(field)
                    field = ""
                    if !row.allSatisfy({ $0.isEmpty }) {
                        rows.append(row)
                    }
                    row = []
                    i += 1
                    continue
                } else if ch == "\n" {
                    row.append(field)
                    field = ""
                    if !row.allSatisfy({ $0.isEmpty }) {
                        rows.append(row)
                    }
                    row = []
                    i += 1
                    continue
                } else {
                    field.append(ch)
                    i += 1
                }
            }
        }
        if !field.isEmpty || !row.isEmpty {
            row.append(field)
            if !row.allSatisfy({ $0.isEmpty }) {
                rows.append(row)
            }
        }
        return rows
    }
}
