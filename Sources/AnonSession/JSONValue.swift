import Foundation

/// JSON object map used for JWT claims (`ctx`) and server-controlled principal context payloads.
public typealias JSONObject = [String: JSONValue]

/// Recursive, strictly `Sendable` JSON value supported inside AnonSession JWT claims and principal context.
public enum JSONValue: Sendable, Equatable, Hashable, Codable {
    /// JSON `null` value.
    case null
    /// JSON boolean value.
    case bool(Bool)
    /// JSON integer value.
    case int(Int64)
    /// JSON floating-point number value.
    case double(Double)
    /// JSON string value.
    case string(String)
    /// JSON array value.
    case array([JSONValue])
    /// JSON object map value.
    case object([String: JSONValue])

    /// Decodes an arbitrary JSON value from a `Decoder`.
    ///
    /// - Parameter decoder: The decoder to read from.
    /// - Throws: `DecodingError` if the input is not valid JSON.
    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let boolValue = try? container.decode(Bool.self) {
            self = .bool(boolValue)
        } else if let intValue = try? container.decode(Int64.self) {
            self = .int(intValue)
        } else if let doubleValue = try? container.decode(Double.self) {
            self = .double(doubleValue)
        } else if let stringValue = try? container.decode(String.self) {
            self = .string(stringValue)
        } else if let arrayValue = try? container.decode([JSONValue].self) {
            self = .array(arrayValue)
        } else if let objectValue = try? container.decode([String: JSONValue].self) {
            self = .object(objectValue)
        } else {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unsupported JSON value"
            )
        }
    }

    /// Encodes this JSON value into an `Encoder`.
    ///
    /// - Parameter encoder: The encoder to write to.
    /// - Throws: `EncodingError` if encoding fails.
    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .null:
            try container.encodeNil()
        case let .bool(value):
            try container.encode(value)
        case let .int(value):
            try container.encode(value)
        case let .double(value):
            try container.encode(value)
        case let .string(value):
            try container.encode(value)
        case let .array(value):
            try container.encode(value)
        case let .object(value):
            try container.encode(value)
        }
    }

    /// Returns the underlying string if this value is `.string`, otherwise `nil`.
    public var stringValue: String? {
        if case let .string(value) = self { return value }
        return nil
    }

    /// Returns the underlying boolean if this value is `.bool`, otherwise `nil`.
    public var boolValue: Bool? {
        if case let .bool(value) = self { return value }
        return nil
    }

    /// Returns the underlying 64-bit integer if this value is `.int` or an integral `.double`, otherwise `nil`.
    public var int64Value: Int64? {
        switch self {
        case let .int(value):
            return value
        case let .double(value) where value.isFinite && value.rounded() == value && value >= Double(Int64.min) && value <= Double(Int64.max):
            return Int64(value)
        default:
            return nil
        }
    }

    /// Returns the underlying double if this value is `.double` or `.int`, otherwise `nil`.
    public var doubleValue: Double? {
        switch self {
        case let .double(value): return value
        case let .int(value): return Double(value)
        default: return nil
        }
    }

    /// Returns the underlying array if this value is `.array`, otherwise `nil`.
    public var arrayValue: [JSONValue]? {
        if case let .array(value) = self { return value }
        return nil
    }

    /// Returns the underlying object dictionary if this value is `.object`, otherwise `nil`.
    public var objectValue: JSONObject? {
        if case let .object(value) = self { return value }
        return nil
    }
}

extension JSONValue: ExpressibleByNilLiteral {
    /// Creates a `.null` JSON value.
    public init(nilLiteral: ()) {
        self = .null
    }
}

extension JSONValue: ExpressibleByBooleanLiteral {
    /// Creates a `.bool` JSON value.
    public init(booleanLiteral value: Bool) {
        self = .bool(value)
    }
}

extension JSONValue: ExpressibleByIntegerLiteral {
    /// Creates an `.int` JSON value.
    public init(integerLiteral value: Int64) {
        self = .int(value)
    }
}

extension JSONValue: ExpressibleByFloatLiteral {
    /// Creates a `.double` JSON value.
    public init(floatLiteral value: Double) {
        self = .double(value)
    }
}

extension JSONValue: ExpressibleByStringLiteral {
    /// Creates a `.string` JSON value.
    public init(stringLiteral value: String) {
        self = .string(value)
    }
}

extension JSONValue: ExpressibleByArrayLiteral {
    /// Creates an `.array` JSON value.
    public init(arrayLiteral elements: JSONValue...) {
        self = .array(elements)
    }
}

extension JSONValue: ExpressibleByDictionaryLiteral {
    /// Creates an `.object` JSON value.
    public init(dictionaryLiteral elements: (String, JSONValue)...) {
        self = .object(Dictionary(uniqueKeysWithValues: elements))
    }
}

internal enum JSONHelpers {
    static func parseContextJSON(_ raw: String) -> JSONObject {
        guard !raw.isEmpty, let data = raw.data(using: .utf8) else {
            return [:]
        }
        guard let decoded = try? JSONDecoder().decode(JSONValue.self, from: data),
              case let .object(object) = decoded else {
            return [:]
        }
        return object
    }

    static func encodeJSONString(_ object: JSONObject) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(JSONValue.object(object))
        guard let string = String(data: data, encoding: .utf8) else {
            throw AnonSessionError(
                status: 400,
                code: "invalid_context",
                message: "Failed to serialize context JSON as UTF-8"
            )
        }
        return string
    }
}
