import Foundation

// Host-smoke decode checks for the generated reference binding (mdk#2362).
// The parser matrix stays in Rust (the shared decoder in
// nostr-directory/src/reference.rs); here the checks that exercise the
// generated Swift surface a real host calls run offline — decodeReference
// is a pure decoder, so no client, account or relay is touched.
//
// The tokens are the SDK-built fixtures the C smoke and the marmot-c command
// test pin (the nostr SDK's TLV order is authoritative; never hand-roll
// bech32 here).
@main
struct ReferenceSmoke {
    static func main() throws {
        let accountIdHex = "3bf0c63fcb93463435af6a2e9c8d6b7d8f3f3f3c8e7e7e7e7e7e7e7e7e7e7e7e"
        let eventIdHex = "0e6d5c4b3a29180f0e6d5c4b3a29180f0e6d5c4b3a29180f0e6d5c4b3a29180f"
        let note = "note1pek4cje69yvq7rndt39n52gcpu8x6hzt8g53srcwd4wykw3frq8sw5t3zk"
        let nevent =
            "nevent1qqsqum2ufvazjxq0pek4cje69yvq7rndt39n52gcpu8x6hzt8g53srczyqalp33lewf5vdp44a4za8yddd7c70el8j88uln70el8uln70el8uqcyqqqqqqgpzdmhxue69uhhyetvv9ujuetcv9khqmr92fl57j"
        let relayHint = "wss://relay.example"

        // A note and an nevent for the same event decode to the same target.
        let fromNote = try decodeReference(reference: note, context: .prose)
        let fromNevent = try decodeReference(reference: nevent, context: .prose)
        guard case .event(let noteEventIdHex) = fromNote.target else {
            preconditionFailure("a note must decode to the event target, got \(fromNote.target)")
        }
        guard case .event(let neventEventIdHex) = fromNevent.target else {
            preconditionFailure("an nevent must decode to the event target, got \(fromNevent.target)")
        }
        precondition(noteEventIdHex == neventEventIdHex, "same event id, same lifted target")
        precondition(noteEventIdHex == eventIdHex, "the target crosses as lowercase hex")
        precondition(
            fromNote.relayHints.isEmpty && fromNote.authorHint == nil && fromNote.kindHint == nil,
            "a bare note carries no hints"
        )

        // The nevent keeps its relay, author and kind hints: the binding may
        // not drop them.
        precondition(fromNevent.relayHints == [relayHint], "relay hints survive")
        precondition(fromNevent.authorHint == accountIdHex, "author hint survives as lowercase hex")
        precondition(fromNevent.kindHint == 1, "the nevent kind crosses as its integer value")

        // Bare hex is ambiguous in prose (a bare 32 bytes is both an event id
        // and a public key): the typed Malformed error surfaces through the
        // binding.
        for hex in [accountIdHex, eventIdHex] {
            do {
                _ = try decodeReference(reference: hex, context: .prose)
                preconditionFailure("bare hex under Prose must fail as Malformed: \(hex)")
            } catch ReferenceDecodeErrorFfi.Malformed {
            }
        }

        // The uniffi surface is lossless where the C ABI refuses: an `naddr`
        // whose identifier carries a U+0000 (d = "pack\0-1", the same
        // SDK-built token smoke.c and the marmot-c command test pin) decodes
        // with those bytes intact, so a host language sees the coordinate
        // the encoder named.
        let nulNaddr =
            "naddr1qqrhqctrdvqz6vgzyqalp33lewf5vdp44a4za8yddd7c70el8j88uln70el8uln70el8uqcyqqq82lsfgwmhf"
        let fromNulNaddr = try decodeReference(reference: nulNaddr, context: .prose)
        guard case .coordinate(let nulKind, let nulAuthorHex, let nulD) = fromNulNaddr.target else {
            preconditionFailure(
                "the naddr must decode to the coordinate target, got \(fromNulNaddr.target)"
            )
        }
        precondition(nulKind == 30078, "the coordinate kind crosses as its integer value")
        precondition(nulAuthorHex == accountIdHex, "the coordinate author crosses as lowercase hex")
        precondition(nulD == "pack\u{0}-1", "the identifier crosses the generated binding byte-for-byte")

        print("Swift reference decode smoke passed")
    }
}
