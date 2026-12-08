use nostr::prelude::*;
use serde_json::{Value, json};
use std::io::Read;
fn main() {
    let mut data = String::new();
    std::io::stdin().read_to_string(&mut data).unwrap();
    let input: Value = serde_json::from_str(&data).unwrap();
    let seed = if input["actor"] == "A" {
        [0xa5u8; 32]
    } else {
        [0x5au8; 32]
    };
    let key = Keys::new(SecretKey::from_slice(&seed).unwrap());
    let output = match input["operation"].as_str().unwrap() {
        "public" => json!(key.public_key().to_hex()),
        "sign" => {
            let unsigned: UnsignedEvent =
                serde_json::from_value(input["unsigned"].clone()).unwrap();
            assert_eq!(unsigned.pubkey, key.public_key());
            let event = unsigned.finalize(&key).unwrap();
            json!(event.sig.to_string())
        }
        "wrap" => {
            let unsigned: UnsignedEvent =
                serde_json::from_value(input["unsigned"].clone()).unwrap();
            assert_eq!(unsigned.pubkey, key.public_key());
            let recipient = PublicKey::from_hex(input["recipient"].as_str().unwrap()).unwrap();
            json!(
                nostr::nips::nip59::GiftWrapBuilder::new(recipient, unsigned)
                    .finalize(&key)
                    .unwrap()
            )
        }
        "unwrap" => {
            let event: Event = serde_json::from_value(input["event"].clone()).unwrap();
            let unwrapped = nostr::nips::nip59::extract_rumor(&key, &event).unwrap();
            json!({"rumor":unwrapped.rumor,"seal_pubkey":unwrapped.sender.to_hex()})
        }
        _ => panic!("unknown operation"),
    };
    println!("{}", output);
}
