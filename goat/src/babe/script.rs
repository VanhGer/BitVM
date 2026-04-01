use bitvm::treepp::*;

/// Bitcoin script that checks whether `msg` (32 bytes) hashes to any of
/// 4 pre-committed HASH160 values.
///
/// ## Stack input (bottom → top)
///
/// `msg`  (32 bytes)
///
/// Succeeds if `HASH160(msg) ∈ {hashes[0], hashes[1], hashes[2], hashes[3]}`.
/// Fails via `OP_VERIFY` otherwise.
pub fn check_hash_lock_script(hashes: [[u8; 20]; 4]) -> Script {
    script! {
        OP_HASH160
        OP_DUP { hashes[0].to_vec() } OP_EQUAL
        OP_OVER { hashes[1].to_vec() } OP_EQUAL OP_BOOLOR
        OP_OVER { hashes[2].to_vec() } OP_EQUAL OP_BOOLOR
        OP_OVER { hashes[3].to_vec() } OP_EQUAL OP_BOOLOR
        OP_VERIFY
        OP_DROP
        OP_TRUE
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::{hash160, Hash};

    use super::*;

    fn make_hashes(msgs: &[[u8; 32]; 4]) -> [[u8; 20]; 4] {
        std::array::from_fn(|i| hash160::Hash::hash(&msgs[i]).to_byte_array())
    }

    #[test]
    fn test_each_committed_msg_accepted() {
        let msgs: [[u8; 32]; 4] = [[0x00; 32], [0x11; 32], [0x22; 32], [0x33; 32]];
        let hashes = make_hashes(&msgs);

        for msg in &msgs {
            let script = script! {
                { msg.to_vec() }
                { check_hash_lock_script(hashes) }
            };
            assert!(execute_script(script).success);
        }
    }

    #[test]
    fn test_unknown_msg_rejected() {
        let msgs: [[u8; 32]; 4] = [[0x00; 32], [0x11; 32], [0x22; 32], [0x33; 32]];
        let hashes = make_hashes(&msgs);

        let script = script! {
            { [0xFFu8; 32].to_vec() }
            { check_hash_lock_script(hashes) }
        };
        assert!(!execute_script(script).success);
    }
}