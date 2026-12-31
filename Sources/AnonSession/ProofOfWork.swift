import Crypto
import Foundation

/// Stateless SHA-256 Proof-of-Work challenge utilities matching AnonSession's `sha256-leading-zero-bits` protocol.
public enum ProofOfWork: Sendable {
    /// Default safety cap on Proof-of-Work hash iterations (`10_000_000`).
    public static let defaultMaxIterations = 10_000_000

    /// Counts consecutive leading zero bits from the most-significant bit of a digest byte sequence.
    ///
    /// - Parameter digest: Raw digest bytes (typically a 32-byte SHA-256 output).
    /// - Returns: Total number of consecutive leading zero bits.
    public static func countLeadingZeroBits<S: Sequence>(_ digest: S) -> Int where S.Element == UInt8 {
        var bits = 0
        for byte in digest {
            if byte == 0 {
                bits += 8
            } else {
                return bits + AnonSessionPolicy.leadingZeroBitsByte(byte)
            }
        }
        return bits
    }

    /// Counts consecutive leading zero bits from the most-significant bit of a `Data` digest.
    ///
    /// - Parameter digest: Raw digest bytes.
    /// - Returns: Total number of consecutive leading zero bits.
    public static func countLeadingZeroBits(_ digest: Data) -> Int {
        var bits = 0
        for byte in digest {
            if byte == 0 {
                bits += 8
            } else {
                return bits + AnonSessionPolicy.leadingZeroBitsByte(byte)
            }
        }
        return bits
    }

    /// Solves an AnonSession stateless SHA-256 Proof-of-Work challenge.
    ///
    /// Finds a decimal nonce string such that `SHA-256("<challenge>:<nonce>")` has at least
    /// `difficulty` leading zero bits (`1...32`). Supports cooperative Swift concurrency `Task` cancellation.
    ///
    /// - Parameters:
    ///   - challenge: Stateless challenge string returned by `POST /v1/challenges/pow`.
    ///   - difficulty: Required leading zero bits (`1...32`).
    ///   - maxIterations: Maximum hash iterations before throwing `pow_exhausted` (default: `10_000_000`).
    ///   - startNonce: Starting non-negative decimal nonce value (default: `0`).
    /// - Returns: Decimal nonce string satisfying the challenge difficulty.
    /// - Throws: ``AnonSessionError`` with code `"invalid_pow_difficulty"`, `"pow_aborted"`, or `"pow_exhausted"`.
    public static func solveChallenge(
        _ challenge: String,
        difficulty: Int,
        maxIterations: Int = defaultMaxIterations,
        startNonce: Int = 0
    ) throws -> String {
        guard (1...32).contains(difficulty) else {
            throw AnonSessionError(
                status: 400,
                code: "invalid_pow_difficulty",
                message: "Invalid PoW difficulty: \(difficulty)"
            )
        }
        guard maxIterations > 0 else {
            throw AnonSessionError(
                status: 500,
                code: "pow_exhausted",
                message: "Failed to solve Proof-of-Work within \(maxIterations) iterations"
            )
        }
        guard startNonce >= 0 else {
            throw AnonSessionError(
                status: 400,
                code: "invalid_pow_nonce",
                message: "Invalid PoW startNonce: \(startNonce)"
            )
        }

        let prefixBytes = Array("\(challenge):".utf8)
        var buffer = [UInt8]()
        buffer.reserveCapacity(prefixBytes.count + 24)
        buffer.append(contentsOf: prefixBytes)
        let prefixCount = prefixBytes.count

        var digits = [UInt8](repeating: 0, count: 24)

        for offset in 0..<maxIterations {
            if (offset & 0xfff) == 0 && Task.isCancelled {
                throw AnonSessionError(
                    status: 499,
                    code: "pow_aborted",
                    message: "Proof-of-Work solve aborted"
                )
            }

            let nonce = startNonce + offset
            buffer.removeSubrange(prefixCount..<buffer.count)

            if nonce == 0 {
                buffer.append(0x30) // '0'
            } else {
                var value = nonce
                var idx = digits.count
                while value > 0 {
                    idx -= 1
                    digits[idx] = UInt8(0x30 + (value % 10))
                    value /= 10
                }
                buffer.append(contentsOf: digits[idx..<digits.count])
            }

            let digest = SHA256.hash(data: buffer)
            if countLeadingZeroBits(digest) >= difficulty {
                return String(nonce)
            }
        }

        throw AnonSessionError(
            status: 500,
            code: "pow_exhausted",
            message: "Failed to solve Proof-of-Work within \(maxIterations) iterations"
        )
    }
}
