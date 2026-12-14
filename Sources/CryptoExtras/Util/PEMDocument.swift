//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftCrypto open source project
//
// Copyright (c) 2019-2021 Apple Inc. and the SwiftCrypto project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftCrypto project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//
#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif
import Crypto

@available(macOS 10.15, iOS 6.0, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
enum ASN1 {
    /// A PEM document is some data, and a discriminator type that is used to advertise the content.
    @available(macOS 10.15, iOS 6.0, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
    struct PEMDocument {
        private static let lineLength = 64

        var type: String

        var derBytes: Data

        init(pemString: String) throws {
            // A PEM document looks like this:
            //
            // -----BEGIN <SOME DISCRIMINATOR>-----
            // <base64 encoded bytes, 64 characters per line>
            // -----END <SOME DISCRIMINATOR>-----
            //
            // This function attempts to parse this string as a PEM document, and returns the discriminator type
            // and the base64 decoded bytes.
            var lines = pemString.split { $0.isNewline }[...]
            guard let first = lines.first, let last = lines.last else {
                throw _CryptoRSAError.invalidPEMDocument
            }

            guard let discriminator = first.pemStartDiscriminator, discriminator == last.pemEndDiscriminator else {
                throw _CryptoRSAError.invalidPEMDocument
            }

            // All but the last line must be 64 bytes. The force unwrap is safe because we require the lines to be
            // greater than zero.
            lines = lines.dropFirst().dropLast()
            guard lines.count > 0,
                lines.dropLast().allSatisfy({ $0.utf8.count == PEMDocument.lineLength }),
                lines.last!.utf8.count <= PEMDocument.lineLength else {
                throw _CryptoRSAError.invalidPEMDocument
            }

            guard let derBytes = PEMBase64.decode(lines.joined()).map({ Data($0) }) else {
                throw _CryptoRSAError.invalidPEMDocument
            }

            self.type = discriminator
            self.derBytes = derBytes
        }

        init(type: String, derBytes: Data) {
            self.type = type
            self.derBytes = derBytes
        }

        var pemString: String {
            var encoded = PEMBase64.encode(self.derBytes)[...]
            let pemLineCount = (encoded.utf8.count + PEMDocument.lineLength) / PEMDocument.lineLength
            var pemLines = [Substring]()
            pemLines.reserveCapacity(pemLineCount + 2)

            pemLines.append("-----BEGIN \(self.type)-----")

            while encoded.count > 0 {
                let prefixIndex = encoded.index(encoded.startIndex, offsetBy: PEMDocument.lineLength, limitedBy: encoded.endIndex) ?? encoded.endIndex
                pemLines.append(encoded[..<prefixIndex])
                encoded = encoded[prefixIndex...]
            }

            pemLines.append("-----END \(self.type)-----")

            return pemLines.joined(separator: "\n")
        }
    }
}

@available(macOS 10.15, iOS 6.0, watchOS 6, tvOS 13, macCatalyst 13, visionOS 1.0, *)
extension Substring {
    fileprivate var pemStartDiscriminator: String? {
        return self.pemDiscriminator(expectedPrefix: "-----BEGIN ", expectedSuffix: "-----")
    }

    fileprivate var pemEndDiscriminator: String? {
        return self.pemDiscriminator(expectedPrefix: "-----END ", expectedSuffix: "-----")
    }

    private func pemDiscriminator(expectedPrefix: String, expectedSuffix: String) -> String? {
        var utf8Bytes = self.utf8[...]

        // We want to split this sequence into three parts: the prefix, the middle, and the end
        let prefixSize = expectedPrefix.utf8.count
        let suffixSize = expectedSuffix.utf8.count

        let prefix = utf8Bytes.prefix(prefixSize)
        utf8Bytes = utf8Bytes.dropFirst(prefixSize)
        let suffix = utf8Bytes.suffix(suffixSize)
        utf8Bytes = utf8Bytes.dropLast(suffixSize)

        guard prefix.elementsEqual(expectedPrefix.utf8), suffix.elementsEqual(expectedSuffix.utf8) else {
            return nil
        }

        return String(utf8Bytes)
    }
}

fileprivate enum PEMBase64 {
    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8)
    private static let pad = UInt8(ascii: "=")

    static func encode<Bytes: Collection>(_ bytes: Bytes) -> String where Bytes.Element == UInt8 {
        let input = Array(bytes)
        var output = [UInt8]()
        output.reserveCapacity((input.count + 2) / 3 * 4)
        for start in stride(from: 0, to: input.count, by: 3) {
            let count = min(3, input.count - start)
            var block: UInt32 = 0
            for offset in 0..<3 {
                block = block << 8 | UInt32(offset < count ? input[start + offset] : 0)
            }
            for index in 0..<4 {
                output.append(index <= count ? alphabet[Int(block >> (18 - 6 * index) & 0x3F)] : pad)
            }
        }
        return String(decoding: output, as: UTF8.self)
    }

    static func decode(_ text: String) -> [UInt8]? {
        let input = Array(text.utf8)
        guard input.count % 4 == 0 else {
            return nil
        }
        var output = [UInt8]()
        output.reserveCapacity(input.count / 4 * 3)
        let quanta = input.count / 4
        for quantum in 0..<quanta {
            let base = quantum * 4
            let padding: Int
            if input[base + 2] == pad {
                guard input[base + 3] == pad, quantum == quanta - 1 else {
                    return nil
                }
                padding = 2
            } else if input[base + 3] == pad {
                guard quantum == quanta - 1 else {
                    return nil
                }
                padding = 1
            } else {
                padding = 0
            }
            var block: UInt32 = 0
            for index in 0..<(4 - padding) {
                guard let value = alphabet.firstIndex(of: input[base + index]) else {
                    return nil
                }
                block |= UInt32(value) << (18 - 6 * index)
            }
            output.append(UInt8(block >> 16 & 0xFF))
            if padding < 2 {
                output.append(UInt8(block >> 8 & 0xFF))
            }
            if padding < 1 {
                output.append(UInt8(block & 0xFF))
            }
        }
        return output
    }
}
