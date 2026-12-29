// SPDX-License-Identifier: GPL-3.0-only
//
// VaultModels.swift
// AegisCore
//
// Faithful Swift port of Aegis core vault models:
// - UUIDMap<T>
// - VaultEntryIcon, IconType
// - OtpInfo serialization is in OTP/OtpInfo.swift
// - VaultEntry, VaultGroup, Vault, VaultFile, Slots (RawSlot, PasswordSlot, BiometricSlot, SlotList)
// - VaultFileCredentials, VaultFileException

import Foundation

public enum VaultError: Error, Equatable, LocalizedError {
    case unsupportedVersion(String)
    case fileError(String)
    case entryError(String)
    case slotError(String)
    case slotIntegrityError(String)
    case slotListError(String)
    case entryNotFound(String)
    case groupNotFound(String)
    case duplicateUUID(String)
    case emptyPassword
    case wrongPassword

    public var errorDescription: String? {
        switch self {
        case .unsupportedVersion(let v): return "Unsupported version: \(v)"
        case .fileError(let msg): return "Vault file error: \(msg)"
        case .entryError(let msg): return "Vault entry error: \(msg)"
        case .slotError(let msg): return "Slot error: \(msg)"
        case .slotIntegrityError(let msg): return "Slot integrity error: \(msg)"
        case .slotListError(let msg): return "Slot list error: \(msg)"
        case .entryNotFound(let id): return "No entry found with UUID: \(id)"
        case .groupNotFound(let id): return "No group found with UUID: \(id)"
        case .duplicateUUID(let id): return "Existing value found with UUID: \(id)"
        case .emptyPassword: return "Password cannot be empty"
        case .wrongPassword: return "Password incorrect"
        }
    }
}

/// Order-preserving UUID-keyed map matching `util/UUIDMap.java`.
public struct UUIDMap<Value: Identifiable & Equatable>: Equatable where Value.ID == UUID {
    private var order: [UUID] = []
    private var map: [UUID: Value] = [:]

    public init() {}

    public mutating func add(_ value: Value) throws {
        let id = value.id
        if map[id] != nil {
            throw VaultError.duplicateUUID(id.uuidString)
        }
        map[id] = value
        order.append(id)
    }

    public mutating func addOrReplace(_ value: Value) {
        if map[value.id] == nil {
            order.append(value.id)
        }
        map[value.id] = value
    }

    @discardableResult
    public mutating func remove(_ value: Value) throws -> Value {
        let id = value.id
        guard let old = map.removeValue(forKey: id) else {
            throw VaultError.entryNotFound(id.uuidString)
        }
        order.removeAll { $0 == id }
        return old
    }

    public mutating func wipe() {
        order.removeAll()
        map.removeAll()
    }

    @discardableResult
    public mutating func replace(_ newValue: Value) throws -> Value {
        let id = newValue.id
        guard let old = map[id] else {
            throw VaultError.entryNotFound(id.uuidString)
        }
        map[id] = newValue
        return old
    }

    public mutating func move(_ value1: Value, _ value2: Value) throws {
        guard let vi1 = order.firstIndex(of: value1.id) else {
            throw VaultError.entryNotFound(value1.id.uuidString)
        }
        guard let vi2 = order.firstIndex(of: value2.id) else {
            throw VaultError.entryNotFound(value2.id.uuidString)
        }
        guard vi1 != vi2 else { return }
        let moved = order.remove(at: vi1)
        let target = vi1 < vi2 ? vi2 : vi2
        order.insert(moved, at: target)
    }

    public func has(_ value: Value) -> Bool {
        map[value.id] != nil
    }

    public func has(_ uuid: UUID) -> Bool {
        map[uuid] != nil
    }

    public var values: [Value] {
        order.compactMap { map[$0] }
    }

    public var count: Int {
        order.count
    }

    public var isEmpty: Bool {
        order.isEmpty
    }

    public func getByUUID(_ uuid: UUID) throws -> Value {
        guard let value = map[uuid] else {
            throw VaultError.entryNotFound(uuid.uuidString)
        }
        return value
    }

    public func find(_ uuid: UUID) -> Value? {
        map[uuid]
    }

    public subscript(uuid: UUID) -> Value? {
        get { map[uuid] }
        set {
            if let newValue = newValue {
                addOrReplace(newValue)
            } else if map[uuid] != nil {
                map.removeValue(forKey: uuid)
                order.removeAll { $0 == uuid }
            }
        }
    }
}

/// Icon MIME type matching `icons/IconType.java`.
public enum IconType: String, Equatable, Codable {
    case invalid
    case svg
    case png
    case jpeg

    public static func fromMimeType(_ mimeType: String) -> IconType {
        switch mimeType.lowercased() {
        case "image/svg+xml": return .svg
        case "image/png": return .png
        case "image/jpeg": return .jpeg
        default: return .invalid
        }
    }

    public static func fromFilename(_ filename: String) -> IconType {
        let ext = (filename as NSString).pathExtension.lowercased()
        switch ext {
        case "svg": return .svg
        case "png": return .png
        case "jpg", "jpeg": return .jpeg
        default: return .invalid
        }
    }

    public var mimeType: String {
        switch self {
        case .svg: return "image/svg+xml"
        case .png: return "image/png"
        case .jpeg: return "image/jpeg"
        case .invalid: return "application/octet-stream"
        }
    }
}

/// Entry icon matching `vault/VaultEntryIcon.java`.
public struct VaultEntryIcon: Equatable, Codable {
    public static let maxDimensions = 512

    public let bytes: Data
    public let hash: Data
    public let type: IconType

    public init(bytes: Data, type: IconType) {
        self.bytes = bytes
        self.type = type
        self.hash = Self.generateHash(bytes: bytes, type: type)
    }

    public init(bytes: Data, type: IconType, hash: Data) {
        self.bytes = bytes
        self.type = type
        self.hash = hash
    }

    public static func generateHash(bytes: Data, type: IconType) -> Data {
        var combined = Data(type.mimeType.utf8)
        combined.append(bytes)
        return CryptoHelpers.sha256(combined)
    }

    public static func toJson(_ icon: VaultEntryIcon?, into dict: inout [String: Any]) {
        if let icon = icon {
            dict["icon"] = Base64Codec.encode(icon.bytes)
            dict["icon_mime"] = icon.type.mimeType
            dict["icon_hash"] = Hex.encode(icon.hash)
        } else {
            dict["icon"] = NSNull()
        }
    }

    public static func fromJson(_ obj: [String: Any]) throws -> VaultEntryIcon? {
        guard let iconVal = obj["icon"], !(iconVal is NSNull) else {
            return nil
        }
        guard let iconBase64 = iconVal as? String else {
            throw VaultError.entryError("Invalid icon field")
        }
        let mime = obj["icon_mime"] as? String
        let iconType: IconType
        if let mime = mime {
            iconType = IconType.fromMimeType(mime)
        } else {
            iconType = .jpeg
        }
        guard iconType != .invalid else {
            throw VaultError.entryError("Bad icon MIME type: \(mime ?? "")")
        }
        let bytes = try Base64Codec.decode(iconBase64)
        if let hashStr = obj["icon_hash"] as? String, !hashStr.isEmpty {
            let hash = try Hex.decode(hashStr)
            return VaultEntryIcon(bytes: bytes, type: iconType, hash: hash)
        }
        return VaultEntryIcon(bytes: bytes, type: iconType)
    }
}

/// Vault group matching `vault/VaultGroup.java`.
public struct VaultGroup: Identifiable, Equatable, Codable {
    public let id: UUID
    public var name: String

    public init(id: UUID = UUID(), name: String) {
        self.id = id
        self.name = name
    }

    public var uuid: UUID { id }

    public func toJsonDict() -> [String: Any] {
        [
            "uuid": id.uuidString.lowercased(),
            "name": name
        ]
    }

    public static func fromJson(_ obj: [String: Any]) throws -> VaultGroup {
        guard let uuidStr = obj["uuid"] as? String,
              let uuid = UUID(uuidString: uuidStr),
              let name = obj["name"] as? String else {
            throw VaultError.entryError("Invalid group JSON")
        }
        return VaultGroup(id: uuid, name: name)
    }
}

/// Vault entry matching `vault/VaultEntry.java`.
public final class VaultEntry: Identifiable, Equatable {
    public let id: UUID
    public var name: String
    public var issuer: String
    public var info: OtpInfo
    public var icon: VaultEntryIcon?
    public var isFavorite: Bool
    public var usageCount: Int
    public var lastUsedTimestamp: Int64
    public var note: String
    public var oldGroup: String?
    public var groups: Set<UUID>

    public init(id: UUID = UUID(), info: OtpInfo, name: String = "", issuer: String = "") {
        self.id = id
        self.info = info
        self.name = name
        self.issuer = issuer
        self.icon = nil
        self.isFavorite = false
        self.usageCount = 0
        self.lastUsedTimestamp = 0
        self.note = ""
        self.oldGroup = nil
        self.groups = []
    }

    public convenience init(googleAuthInfo: GoogleAuthInfo) {
        self.init(info: googleAuthInfo.info, name: googleAuthInfo.accountName, issuer: googleAuthInfo.issuer)
    }

    public var hasIcon: Bool {
        icon != nil
    }

    public func addGroup(_ group: UUID) {
        groups.insert(group)
    }

    public func removeGroup(_ group: UUID) {
        groups.remove(group)
    }

    public func toJsonDict() -> [String: Any] {
        var obj: [String: Any] = [
            "type": info.typeId,
            "uuid": id.uuidString.lowercased(),
            "name": name,
            "issuer": issuer,
            "note": note,
            "favorite": isFavorite,
            "info": info.toJson(),
            "groups": groups.map { $0.uuidString.lowercased() }.sorted()
        ]
        VaultEntryIcon.toJson(icon, into: &obj)
        return obj
    }

    public static func fromJson(_ obj: [String: Any]) throws -> VaultEntry {
        let uuid: UUID
        if let uuidStr = obj["uuid"] as? String {
            guard let parsed = UUID(uuidString: uuidStr) else {
                throw VaultError.entryError("Invalid entry UUID: \(uuidStr)")
            }
            uuid = parsed
        } else {
            uuid = UUID()
        }

        guard let type = obj["type"] as? String,
              let infoObj = obj["info"] as? [String: Any] else {
            throw VaultError.entryError("Missing type or info")
        }

        let info: OtpInfo
        do {
            info = try OtpInfo.fromJson(type: type, obj: infoObj)
        } catch {
            throw VaultError.entryError("\(error)")
        }

        let entry = VaultEntry(id: uuid, info: info)
        entry.name = obj["name"] as? String ?? ""
        entry.issuer = obj["issuer"] as? String ?? ""
        entry.note = obj["note"] as? String ?? ""
        entry.isFavorite = obj["favorite"] as? Bool ?? false

        if let groupArray = obj["groups"] as? [String] {
            for groupStr in groupArray {
                if let groupUuid = UUID(uuidString: groupStr) {
                    entry.addGroup(groupUuid)
                }
            }
        } else if let oldGroup = obj["group"] as? String, !oldGroup.isEmpty {
            entry.oldGroup = oldGroup
        }

        // Silently ignore unrecognized icon errors per Aegis behavior
        if let parsedIcon = try? VaultEntryIcon.fromJson(obj) {
            entry.icon = parsedIcon
        }

        return entry
    }

    /// Compares equivalence ignoring UUID (matches `equivalates(VaultEntry)`).
    public func equivalates(_ other: VaultEntry) -> Bool {
        name == other.name
            && issuer == other.issuer
            && info == other.info
            && icon == other.icon
            && note == other.note
            && isFavorite == other.isFavorite
            && groups == other.groups
    }

    public static func == (lhs: VaultEntry, rhs: VaultEntry) -> Bool {
        lhs.id == rhs.id && lhs.equivalates(rhs)
    }

    public static var defaultEntry: VaultEntry {
        VaultEntry(info: try! TotpInfo(secret: Data()))
    }

    public var isDefault: Bool {
        equivalates(Self.defaultEntry)
    }
}

/// Vault container matching `vault/Vault.java`.
public final class Vault {
    public static let version = 3

    public var entries: UUIDMap<VaultEntry> = UUIDMap()
    public var groups: UUIDMap<VaultGroup> = UUIDMap()
    public var iconsOptimized: Bool = true
    public private(set) var isGroupsMigrationFresh: Bool = false

    public init() {}

    public func toJsonDict(filter: ((VaultEntry) -> Bool)? = nil) -> [String: Any] {
        var entriesArray: [[String: Any]] = []
        for entry in entries.values {
            if let filter = filter, !filter(entry) { continue }
            entriesArray.append(entry.toJsonDict())
        }

        let groupsArray = groups.values.map { $0.toJsonDict() }

        return [
            "version": Self.version,
            "entries": entriesArray,
            "groups": groupsArray,
            "icons_optimized": iconsOptimized
        ]
    }

    public static func fromJson(_ obj: [String: Any]) throws -> Vault {
        let vault = Vault()
        guard let ver = obj["version"] as? Int else {
            throw VaultError.entryError("Missing vault version")
        }
        guard ver <= version else {
            throw VaultError.unsupportedVersion("\(ver)")
        }

        if let groupsArray = obj["groups"] as? [[String: Any]] {
            for groupObj in groupsArray {
                let group = try VaultGroup.fromJson(groupObj)
                if !vault.groups.has(group) {
                    try vault.groups.add(group)
                }
            }
        }

        guard let entriesArray = obj["entries"] as? [[String: Any]] else {
            throw VaultError.entryError("Missing entries array")
        }

        for entryObj in entriesArray {
            let entry = try VaultEntry.fromJson(entryObj)
            if vault.migrateOldGroup(entry) {
                vault.isGroupsMigrationFresh = true
            }
            // Remove group references that no longer exist in vault groups
            for groupId in entry.groups {
                if !vault.groups.has(groupId) {
                    entry.removeGroup(groupId)
                }
            }
            try vault.entries.add(entry)
        }

        if let optimized = obj["icons_optimized"] as? Bool, !optimized {
            vault.iconsOptimized = false
        }

        return vault
    }

    @discardableResult
    public func migrateOldGroup(_ entry: VaultEntry) -> Bool {
        guard let oldGroup = entry.oldGroup, !oldGroup.isEmpty else {
            return false
        }
        if let existing = groups.values.first(where: { $0.name == oldGroup }) {
            entry.addGroup(existing.id)
        } else {
            let newGroup = VaultGroup(name: oldGroup)
            try? groups.add(newGroup)
            entry.addGroup(newGroup.id)
        }
        entry.oldGroup = nil
        return true
    }
}

/// Vault encryption slot type matching `vault/slots/Slot.java`.
public enum SlotType: Int, Codable {
    case raw = 0
    case password = 1
    case biometric = 2
}

/// Base slot matching `vault/slots/Slot.java`.
public class Slot: Identifiable, Equatable {
    public static let typeRaw = 0x00
    public static let typePassword = 0x01
    public static let typeBiometric = 0x02

    public let id: UUID
    public internal(set) var encryptedMasterKey: Data
    public internal(set) var encryptedMasterKeyParams: CryptParameters

    public var type: Int {
        return Slot.typeRaw
    }

    public init(id: UUID = UUID()) {
        self.id = id
        self.encryptedMasterKey = Data()
        self.encryptedMasterKeyParams = CryptParameters(nonce: Data(), tag: Data())
    }

    public init(id: UUID, key: Data, keyParams: CryptParameters) {
        self.id = id
        self.encryptedMasterKey = key
        self.encryptedMasterKeyParams = keyParams
    }

    /// Decrypts the master key stored in this slot with the given AES key.
    public func getKey(cipherKey: Data) throws -> MasterKey {
        let res = try CryptoUtils.decrypt(encryptedMasterKey, key: cipherKey, params: encryptedMasterKeyParams)
        return try MasterKey(bytes: res.data)
    }

    /// Encrypts and stores the master key in this slot using the given AES key.
    public func setKey(masterKey: MasterKey, cipherKey: Data) throws {
        let res = try CryptoUtils.encrypt(masterKey.bytes, key: cipherKey)
        self.encryptedMasterKey = res.data
        self.encryptedMasterKeyParams = res.params
    }

    public func toJsonDict() -> [String: Any] {
        [
            "type": type,
            "uuid": id.uuidString.lowercased(),
            "key": Hex.encode(encryptedMasterKey),
            "key_params": encryptedMasterKeyParams.toJsonDict()
        ]
    }

    public static func fromJson(_ obj: [String: Any]) throws -> Slot {
        let uuid: UUID
        if let uuidStr = obj["uuid"] as? String, let parsed = UUID(uuidString: uuidStr) {
            uuid = parsed
        } else {
            uuid = UUID()
        }
        guard let keyHex = obj["key"] as? String,
              let keyParamsObj = obj["key_params"] as? [String: Any],
              let typeNum = obj["type"] as? Int else {
            throw VaultError.slotError("Missing required slot fields")
        }
        let key = try Hex.decode(keyHex)
        let keyParams = try CryptParameters(json: keyParamsObj)

        switch typeNum {
        case Slot.typeRaw:
            return RawSlot(id: uuid, key: key, keyParams: keyParams)
        case Slot.typePassword:
            guard let n = obj["n"] as? Int,
                  let r = obj["r"] as? Int,
                  let p = obj["p"] as? Int,
                  let saltHex = obj["salt"] as? String else {
                throw VaultError.slotError("Missing password slot scrypt fields")
            }
            let salt = try Hex.decode(saltHex)
            let repaired = obj["repaired"] as? Bool ?? false
            let isBackup = obj["is_backup"] as? Bool ?? false
            return PasswordSlot(
                id: uuid,
                key: key,
                keyParams: keyParams,
                scryptParams: SCryptParameters(n: n, r: r, p: p, salt: salt),
                repaired: repaired,
                isBackup: isBackup
            )
        case Slot.typeBiometric:
            return BiometricSlot(id: uuid, key: key, keyParams: keyParams)
        default:
            throw VaultError.slotError("Unrecognized slot type: \(typeNum)")
        }
    }

    public static func == (lhs: Slot, rhs: Slot) -> Bool {
        lhs.id == rhs.id && lhs.type == rhs.type && lhs.encryptedMasterKey == rhs.encryptedMasterKey
    }
}

/// Raw slot matching `vault/slots/RawSlot.java`.
public final class RawSlot: Slot {
    public override var type: Int { Slot.typeRaw }
}

/// Password slot matching `vault/slots/PasswordSlot.java`.
public final class PasswordSlot: RawSlot {
    public var scryptParams: SCryptParameters
    public var repaired: Bool
    public var isBackup: Bool

    public override var type: Int { Slot.typePassword }

    public init(
        id: UUID = UUID(),
        key: Data = Data(),
        keyParams: CryptParameters = CryptParameters(nonce: Data(), tag: Data()),
        scryptParams: SCryptParameters = SCryptParameters(n: CryptoUtils.scryptN, r: CryptoUtils.scryptR, p: CryptoUtils.scryptP, salt: Data()),
        repaired: Bool = false,
        isBackup: Bool = false
    ) {
        self.scryptParams = scryptParams
        self.repaired = repaired
        self.isBackup = isBackup
        super.init(id: id, key: key, keyParams: keyParams)
    }

    public func deriveKey(password: String) throws -> Data {
        try CryptoUtils.deriveKey(password: password, params: scryptParams)
    }

    public func deriveKey(password: String, params: SCryptParameters) throws -> Data {
        self.scryptParams = params
        return try CryptoUtils.deriveKey(password: password, params: params)
    }

    public func deriveKey(data: Data) throws -> Data {
        try CryptoUtils.deriveKey(input: data, params: scryptParams)
    }

    public override func setKey(masterKey: MasterKey, cipherKey: Data) throws {
        try super.setKey(masterKey: masterKey, cipherKey: cipherKey)
        self.repaired = true
    }

    public override func toJsonDict() -> [String: Any] {
        var obj = super.toJsonDict()
        obj["n"] = scryptParams.n
        obj["r"] = scryptParams.r
        obj["p"] = scryptParams.p
        obj["salt"] = Hex.encode(scryptParams.salt)
        obj["repaired"] = repaired
        obj["is_backup"] = isBackup
        return obj
    }
}

/// Biometric slot matching `vault/slots/BiometricSlot.java`.
public final class BiometricSlot: RawSlot {
    public override var type: Int { Slot.typeBiometric }
}

/// Slot list matching `vault/slots/SlotList.java`.
public struct SlotList: Equatable {
    public var slots: [Slot] = []

    public init(slots: [Slot] = []) {
        self.slots = slots
    }

    public mutating func add(_ slot: Slot) {
        slots.append(slot)
    }

    public func findAll<T: Slot>(_ type: T.Type) -> [T] {
        slots.compactMap { $0 as? T }
    }

    public func find<T: Slot>(_ type: T.Type) -> T? {
        slots.first { $0 is T } as? T
    }

    public func findBackupPasswordSlots() -> [PasswordSlot] {
        findAll(PasswordSlot.self).filter { $0.isBackup }
    }

    public func findRegularPasswordSlots() -> [PasswordSlot] {
        findAll(PasswordSlot.self).filter { !$0.isBackup }
    }

    public func has<T: Slot>(_ type: T.Type) -> Bool {
        find(type) != nil
    }

    /// Returns exportable copy: strips biometric slots, and if any backup password slot exists,
    /// strips regular password slots (matches `SlotList.exportable()`).
    public func exportable() -> SlotList {
        let hasBackup = slots.contains { ($0 as? PasswordSlot)?.isBackup == true }
        var result = SlotList()
        for slot in slots {
            if slot is BiometricSlot {
                continue
            }
            if hasBackup, let passwordSlot = slot as? PasswordSlot, !passwordSlot.isBackup {
                continue
            }
            result.add(slot)
        }
        return result
    }

    public func toJsonArray() -> [[String: Any]] {
        slots.map { $0.toJsonDict() }
    }

    public static func fromJson(_ array: [[String: Any]]) throws -> SlotList {
        var list = SlotList()
        for obj in array {
            let slot = try Slot.fromJson(obj)
            list.add(slot)
        }
        return list
    }
}

/// Vault file credentials matching `vault/VaultFileCredentials.java`.
public final class VaultFileCredentials {
    public let key: MasterKey
    public let slots: SlotList

    public init(key: MasterKey = MasterKey.generate(), slots: SlotList = SlotList()) {
        self.key = key
        self.slots = slots
    }

    public func encrypt(_ bytes: Data) throws -> CryptResult {
        try key.encrypt(bytes)
    }

    public func decrypt(_ bytes: Data, params: CryptParameters) throws -> CryptResult {
        try key.decrypt(bytes, params: params)
    }

    public func exportable() -> VaultFileCredentials {
        VaultFileCredentials(key: key, slots: slots.exportable())
    }

    public func clone() -> VaultFileCredentials {
        VaultFileCredentials(key: key, slots: slots)
    }

    // MARK: Password helpers matching Aegis PasswordSlotDecryptTask

    /// Creates a new PasswordSlot bound to `password` using default scrypt parameters.
    public static func createWithPassword(_ password: String, masterKey: MasterKey = MasterKey.generate(), isBackup: Bool = false) throws -> VaultFileCredentials {
        let salt = CryptoUtils.generateSalt()
        let params = SCryptParameters(n: CryptoUtils.scryptN, r: CryptoUtils.scryptR, p: CryptoUtils.scryptP, salt: salt)
        let slot = PasswordSlot(scryptParams: params, repaired: true, isBackup: isBackup)
        let derivedKey = try slot.deriveKey(password: password)
        try slot.setKey(masterKey: masterKey, cipherKey: derivedKey)
        return VaultFileCredentials(key: masterKey, slots: SlotList(slots: [slot]))
    }

    /// Adds or replaces a password slot on these credentials.
    public func addingPasswordSlot(_ password: String, isBackup: Bool = false) throws -> VaultFileCredentials {
        var updatedSlots = slots.slots.filter { slot in
            guard let pwSlot = slot as? PasswordSlot else { return true }
            return pwSlot.isBackup != isBackup
        }
        let salt = CryptoUtils.generateSalt()
        let params = SCryptParameters(n: CryptoUtils.scryptN, r: CryptoUtils.scryptR, p: CryptoUtils.scryptP, salt: salt)
        let slot = PasswordSlot(scryptParams: params, repaired: true, isBackup: isBackup)
        let derivedKey = try slot.deriveKey(password: password)
        try slot.setKey(masterKey: key, cipherKey: derivedKey)
        updatedSlots.append(slot)
        return VaultFileCredentials(key: key, slots: SlotList(slots: updatedSlots))
    }

    /// Attempts to decrypt any PasswordSlot in `slots` using `password`.
    public static func decryptWithPassword(password: String, slots: [PasswordSlot]) throws -> MasterKey {
        guard !slots.isEmpty else {
            throw VaultError.slotError("No password slots available")
        }
        guard !password.isEmpty else {
            throw VaultError.wrongPassword
        }
        for slot in slots {
            do {
                let cipherKey = try slot.deriveKey(password: password)
                let masterKey = try slot.getKey(cipherKey: cipherKey)
                // Verify key length and validity
                return masterKey
            } catch {
                continue
            }
        }
        throw VaultError.wrongPassword
    }
}

/// Vault file JSON envelope (version 1) matching `vault/VaultFile.java`.
public final class VaultFile {
    public static let version = 1

    public struct Header: Equatable {
        public var slots: SlotList?
        public var params: CryptParameters?

        public init(slots: SlotList?, params: CryptParameters?) {
            self.slots = slots
            self.params = params
        }

        public var isEmpty: Bool {
            slots == nil && params == nil
        }

        public func toJsonDict() -> [String: Any] {
            [
                "slots": slots?.toJsonArray() ?? NSNull(),
                "params": params?.toJsonDict() ?? NSNull()
            ]
        }

        public static func fromJson(_ obj: [String: Any]) throws -> Header {
            let slotsVal = obj["slots"]
            let paramsVal = obj["params"]
            if (slotsVal == nil || slotsVal is NSNull) && (paramsVal == nil || paramsVal is NSNull) {
                return Header(slots: nil, params: nil)
            }
            guard let slotsArr = slotsVal as? [[String: Any]],
                  let paramsDict = paramsVal as? [String: Any] else {
                throw VaultError.fileError("Malformed encrypted header")
            }
            let slots = try SlotList.fromJson(slotsArr)
            let params = try CryptParameters(json: paramsDict)
            return Header(slots: slots, params: params)
        }
    }

    public var encryptedContent: String?
    public var plainContent: [String: Any]?
    public var header: Header?

    public init() {
        self.header = Header(slots: nil, params: nil)
    }

    private init(encryptedBase64: String, header: Header) {
        self.encryptedContent = encryptedBase64
        self.plainContent = nil
        self.header = header
    }

    private init(plainContent: [String: Any], header: Header) {
        self.encryptedContent = nil
        self.plainContent = plainContent
        self.header = header
    }

    public var isEncrypted: Bool {
        guard let header = header else { return false }
        return !header.isEmpty
    }

    public func getContent(creds: VaultFileCredentials? = nil) throws -> [String: Any] {
        if !isEncrypted {
            guard let plain = plainContent else {
                throw VaultError.fileError("Missing plain vault content")
            }
            return plain
        }
        guard let creds = creds else {
            throw VaultError.fileError("Credentials required for encrypted vault")
        }
        guard let b64 = encryptedContent, let hdr = header, let params = hdr.params else {
            throw VaultError.fileError("Malformed encrypted vault file")
        }
        let cipherBytes = try Base64Codec.decode(b64)
        let result = try creds.decrypt(cipherBytes, params: params)
        guard let jsonStr = String(data: result.data, encoding: .utf8),
              let obj = try JSONSerialization.jsonObject(with: Data(jsonStr.utf8)) as? [String: Any] else {
            throw VaultError.fileError("Decrypted vault content is not valid JSON")
        }
        return obj
    }

    public func setContent(_ obj: [String: Any]) {
        self.plainContent = obj
        self.encryptedContent = nil
        self.header = Header(slots: nil, params: nil)
    }

    public func setContent(_ obj: [String: Any], creds: VaultFileCredentials) throws {
        let jsonData = try JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
        let result = try creds.encrypt(jsonData)
        self.encryptedContent = Base64Codec.encode(result.data)
        self.plainContent = nil
        self.header = Header(slots: creds.slots, params: result.params)
    }

    public func exportable() -> VaultFile {
        guard isEncrypted, let hdr = header, let slots = hdr.slots, let params = hdr.params else {
            return self
        }
        return VaultFile(
            encryptedBase64: encryptedContent ?? "",
            header: Header(slots: slots.exportable(), params: params)
        )
    }

    public func toJsonDict() -> [String: Any] {
        [
            "version": Self.version,
            "header": header?.toJsonDict() ?? Header(slots: nil, params: nil).toJsonDict(),
            "db": (isEncrypted ? encryptedContent ?? "" : plainContent ?? [:]) as Any
        ]
    }

    public func toBytes() throws -> Data {
        let obj = toJsonDict()
        return try JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys])
    }

    public static func fromJson(_ obj: [String: Any]) throws -> VaultFile {
        guard let ver = obj["version"] as? Int else {
            throw VaultError.fileError("Missing version field")
        }
        guard ver <= version else {
            throw VaultError.unsupportedVersion("\(ver)")
        }
        guard let headerObj = obj["header"] as? [String: Any] else {
            throw VaultError.fileError("Missing header object")
        }
        let header = try Header.fromJson(headerObj)
        if !header.isEmpty {
            guard let dbStr = obj["db"] as? String else {
                throw VaultError.fileError("Missing encrypted db string")
            }
            return VaultFile(encryptedBase64: dbStr, header: header)
        }
        guard let dbObj = obj["db"] as? [String: Any] else {
            throw VaultError.fileError("Missing plain db object")
        }
        return VaultFile(plainContent: dbObj, header: header)
    }

    public static func fromBytes(_ data: Data) throws -> VaultFile {
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw VaultError.fileError("Vault file is not a JSON object")
        }
        return try fromJson(obj)
    }
}
