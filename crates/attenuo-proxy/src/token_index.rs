//! Finds any of many tokens in one pass over an answer, for
//! [`SearchList`](crate::user_credential::SearchList).
//!
//! The index holds the last [`END`] bytes of every token, because the start of a signed token is
//! often the same for all of a broker's tokens and its end is not. At each place of the answer
//! the [`END`] bytes that stop there are looked up, first in a small bit filter and then in a
//! map. Only where a token's end stands is the rest of a token compared, from its end backwards.
//!
//! **Size.** Some 80 bytes for each token, whatever its length, and no copy of a token but its
//! end. An automaton would take several times that for the ends, and far more for whole tokens.
//!
//! **Work.** One step for each byte of the answer, whatever the number of tokens, and the bytes
//! of tokens that are compared, which are bounded. Of the tokens with one end at most one can
//! stop at a place, and bisection finds it: a token that ends with another one is left out, since
//! the other one is found wherever it is. Pieces of ordinary tokens overlap in an answer by a few
//! bytes at most, so there the compared bytes stay a few for each byte of the answer. With tokens
//! that end with many equal letters, or another short text over and over, and an answer full of
//! the same there can be many more. So the index gives up when they are more than a search for
//! each token apart would take, and the caller does that search.
//!
//! The keys of the filter are random for each index. So an upstream, which knows the tokens it
//! got, cannot make an answer that passes the filter at places where no token ends.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::ops::Range;

use crate::credential::MIN_SECRET_BYTES;

/// How many bytes of a token's end are looked up.
const END: usize = 16;
// No token is shorter, so every one has a whole end.
const _: () = assert!(END <= MIN_SECRET_BYTES);
/// Bits of the filter for each token: about 1 place in 64 passes it by chance.
const FILTER_BITS: usize = 64;
/// How many bytes of tokens are compared for each byte of an answer before the index gives up,
/// for a short list. A longer one has one for each token. Tokens that all have the same long end
/// need one for each step of the bisection, which is fewer.
const COMPARED_PER_BYTE: usize = 32;

/// A token to search for.
pub(crate) trait Token {
    /// Its bytes, at least [`MIN_SECRET_BYTES`] of them.
    fn bytes(&self) -> &[u8];
}

/// The ends of some tokens. The tokens themselves stay with the caller, who gives the same ones
/// to every call.
pub(crate) struct TokenIndex {
    keys: [u64; 2],
    /// A power of two of bits.
    filter: Vec<u64>,
    /// The tokens with each end, as a range of `order`.
    by_end: HashMap<[u8; END], Range<usize>>,
    /// The places of the tokens in the caller's list, by the bytes of the tokens read backwards.
    /// None of them ends with another one.
    order: Vec<u32>,
}

impl TokenIndex {
    /// Of `tokens`.
    pub(crate) fn of<T: Token>(tokens: &[T]) -> Self {
        let bytes = |at: u32| tokens[at as usize].bytes();
        let mut sorted: Vec<u32> = (0u32..).take(tokens.len()).collect();
        sorted.sort_unstable_by(|a, b| bytes(*a).iter().rev().cmp(bytes(*b).iter().rev()));
        // Read backwards, a token stands right behind the ones it ends with.
        let mut order: Vec<u32> = Vec::with_capacity(sorted.len());
        for at in sorted {
            if !order.last().is_some_and(|o| bytes(at).ends_with(bytes(*o))) {
                order.push(at);
            }
        }
        let random = RandomState::new();
        let bits = (order.len() * FILTER_BITS).next_power_of_two();
        let mut index = Self {
            keys: [random.hash_one(0), random.hash_one(1)],
            filter: vec![0; bits.div_ceil(64)],
            by_end: HashMap::new(),
            order,
        };
        for (n, at) in index.order.iter().enumerate() {
            let Some(end) = bytes(*at).last_chunk::<END>() else {
                continue;
            };
            index.by_end.entry(*end).or_insert(n..n).end = n + 1;
        }
        for end in index.by_end.keys() {
            let (word, bit) = index.place(end);
            index.filter[word] |= bit;
        }
        index
    }

    /// The word and the bit of the filter for `end`.
    #[allow(clippy::cast_possible_truncation)] // The halves are taken apart.
    fn place(&self, end: &[u8; END]) -> (usize, u64) {
        let end = u128::from_le_bytes(*end);
        let [low, high] = [end as u64 ^ self.keys[0], (end >> 64) as u64 ^ self.keys[1]];
        let product = u128::from(low) * u128::from(high);
        let mixed = (product >> 64) as u64 ^ product as u64;
        let word = (mixed >> 6) as usize & (self.filter.len() - 1);
        (word, 1 << (mixed & 63))
    }

    /// Does `text` hold one of the `tokens` the index was made of? `None` when it takes more
    /// than [`COMPARED_PER_BYTE`], or one compared byte for each token, to tell.
    pub(crate) fn find<T: Token>(&self, tokens: &[T], text: &[u8]) -> Option<bool> {
        let mut left = text
            .len()
            .saturating_mul(COMPARED_PER_BYTE.max(tokens.len()));
        for (at, end) in text.windows(END).enumerate() {
            let Some(end) = end.first_chunk::<END>() else {
                continue;
            };
            let (word, bit) = self.place(end);
            if self.filter[word] & bit == 0 {
                continue;
            }
            let Some(range) = self.by_end.get(end) else {
                continue;
            };
            let before = &text[..at];
            let mut range = range.clone();
            while !range.is_empty() {
                let middle = range.start + range.len() / 2;
                let token = tokens[self.order[middle] as usize].bytes();
                let token = &token[..token.len() - END];
                let (order, compared) = backwards(token, before);
                left = left.checked_sub(compared)?;
                match order {
                    // The whole token stands there.
                    None => return Some(true),
                    Some(Ordering::Less) => range.start = middle + 1,
                    Some(_) => range.end = middle,
                }
            }
        }
        Some(false)
    }
}

/// How `token` compares with the end of `text`, both read backwards, and how many bytes were
/// compared. `None` when `text` ends with `token`.
fn backwards(token: &[u8], text: &[u8]) -> (Option<Ordering>, usize) {
    let pairs = token.iter().rev().zip(text.iter().rev());
    let same = pairs.take_while(|(a, b)| a == b).count();
    let order = match (token.len() - same, text.len() - same) {
        (0, _) => None,
        // The token is longer than what is there.
        (_, 0) => Some(Ordering::Greater),
        (t, x) => Some(token[t - 1].cmp(&text[x - 1])),
    };
    (order, same + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Token for Vec<u8> {
        fn bytes(&self) -> &[u8] {
            self
        }
    }

    /// A generator that gives the same numbers in every run (SplitMix64).
    struct Numbers(u64);

    impl Numbers {
        fn below(&mut self, n: usize) -> usize {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            usize::try_from((z ^ (z >> 31)) % n as u64).unwrap()
        }

        /// `len` letters out of the first `letters` of the alphabet.
        fn text(&mut self, letters: usize, len: usize) -> Vec<u8> {
            (0..len)
                .map(|_| b"abcdefghijklmnopqrstuvwxyz"[self.below(letters)])
                .collect()
        }
    }

    fn one_by_one(tokens: &[Vec<u8>], text: &[u8]) -> bool {
        tokens
            .iter()
            .any(|t| text.windows(t.len()).any(|w| w == t.as_slice()))
    }

    /// The index finds what a search for each token finds, whatever the tokens and the text:
    /// with few letters, so that ends are shared, tokens stand in each other and ends stand at
    /// many places; with pieces of tokens; with bytes that are not text.
    #[test]
    fn it_finds_what_a_search_for_each_token_finds() {
        let mut numbers = Numbers(46);
        let mut found = [0; 2];
        for round in 0..6_000 {
            let letters = [1, 2, 3, 26][round % 4];
            let shared_len = numbers.below(30);
            let shared = numbers.text(letters, shared_len);
            let mut tokens: Vec<Vec<u8>> = Vec::new();
            for _ in 0..1 + numbers.below(12) {
                let len = END + numbers.below(24);
                let mut token = numbers.text(letters, len);
                match numbers.below(4) {
                    // With an end that others have too.
                    0 => token.extend_from_slice(&shared),
                    // With another token in it, at its end or before.
                    1 if !tokens.is_empty() => {
                        let other = numbers.below(tokens.len());
                        token.extend_from_slice(&tokens[other].clone());
                        let more = numbers.below(3);
                        token.extend(numbers.text(letters, more));
                    }
                    _ => {}
                }
                tokens.push(token);
            }
            let mut text = Vec::new();
            for _ in 0..numbers.below(8) {
                let token = &tokens[numbers.below(tokens.len())];
                // A token but for some bytes at one side or the other, and now and then whole.
                let cut = numbers.below(5).saturating_sub(1);
                match numbers.below(3) {
                    0 => text.extend_from_slice(&token[cut..]),
                    1 => text.extend_from_slice(&token[..token.len() - cut]),
                    _ => {
                        let len = numbers.below(40);
                        text.extend(numbers.text(letters, len));
                    }
                }
                if numbers.below(3) == 0 {
                    text.push([0xff, 0xc3, b'"', 0][numbers.below(4)]);
                }
            }
            let index = TokenIndex::of(&tokens);
            let expected = one_by_one(&tokens, &text);
            assert_eq!(index.find(&tokens, &text), Some(expected), "round {round}");
            found[usize::from(expected)] += 1;
        }
        assert!(found.iter().all(|n| *n > 1_000), "{found:?}");
    }

    /// Each of many tokens is found where it stands: at the start, in the middle, at the end and
    /// alone. Without its first or its last byte it is not.
    #[test]
    fn each_of_many_tokens_is_found() {
        let mut numbers = Numbers(1);
        let mut tokens = Vec::new();
        for i in 0..2_000 {
            // The start is the same for all, and some share an end.
            let mut token = b"header.".to_vec();
            token.extend(numbers.text(26, 40 + i % 7));
            if i % 3 == 0 {
                token.extend_from_slice(b".the-same-end-for-many-tokens");
            }
            tokens.push(token);
        }
        let index = TokenIndex::of(&tokens);
        for token in &tokens {
            let (first, last) = (&token[1..], &token[..token.len() - 1]);
            for (before, after) in [("", ""), ("", "\"}"), ("{\"x\":\"", ""), ("a ", " b")] {
                let with = |t: &[u8]| [before.as_bytes(), t, after.as_bytes()].concat();
                assert_eq!(index.find(&tokens, &with(token)), Some(true));
                assert_eq!(index.find(&tokens, &with(first)), Some(false));
                assert_eq!(index.find(&tokens, &with(last)), Some(false));
            }
        }
        for text in [&b""[..], b"short", b"header.", &[b'a'; 16], &[0xff; 100]] {
            assert_eq!(index.find(&tokens, text), Some(false));
        }
        assert_eq!(
            TokenIndex::of::<Vec<u8>>(&[]).find::<Vec<u8>>(&[], b"0123456789abcdefg"),
            Some(false)
        );
    }

    /// The bound on the compared bytes holds for a text made of the tokens' own pieces, and is
    /// reached only with tokens that repeat themselves.
    #[test]
    fn it_gives_up_only_for_tokens_that_repeat_themselves() {
        let mut numbers = Numbers(7);
        let without_first = |tokens: &[Vec<u8>], numbers: &mut Numbers| {
            let mut text = Vec::new();
            while text.len() < 100_000 {
                text.extend_from_slice(&tokens[numbers.below(tokens.len())][1..]);
                text.push(b'!');
            }
            text
        };
        let ordinary: Vec<Vec<u8>> = (0..500).map(|_| numbers.text(26, 900)).collect();
        // Only the first 8 bytes tell them apart.
        let end = numbers.text(26, 900);
        let one_end: Vec<Vec<u8>> = (0..5_000)
            .map(|_| [numbers.text(26, 8), end.clone()].concat())
            .collect();
        for tokens in [&ordinary, &one_end] {
            let index = TokenIndex::of(tokens);
            let text = without_first(tokens, &mut numbers);
            assert_eq!(index.find(tokens, &text), Some(false));
            let ends: Vec<u8> = tokens
                .iter()
                .flat_map(|t| t[t.len() - END..].to_vec())
                .collect();
            assert_eq!(index.find(tokens, &ends), Some(false));
        }
        let ends_at = one_end.iter().map(|_| end.as_slice()).take(100);
        let shared = ends_at.collect::<Vec<_>>().concat();
        assert_eq!(
            TokenIndex::of(&one_end).find(&one_end, &shared),
            Some(false)
        );

        let repeating: Vec<Vec<u8>> = (0..20)
            .map(|i| [numbers.text(26, 8 + i), vec![b'a'; 5_000]].concat())
            .collect();
        let text = without_first(&[vec![b'a'; 5_001]], &mut numbers);
        assert_eq!(TokenIndex::of(&repeating).find(&repeating, &text), None);
    }
}
