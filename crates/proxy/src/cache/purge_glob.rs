//! The globs of wildcard cache purges, matched without a regex.
//!
//! - `*` matches any characters except `/`, or none.
//! - `**` matches any characters, or none.
//! - `?` matches one character.
//! - Every other character matches itself, and the whole URL has to match.
//!
//! A glob is matched one character of the URL at a time, against the set of
//! the glob's positions that the characters so far can reach, held as bits
//! (the Shift-And method). A match takes time proportional to the length of
//! the URL times the number of 64-bit words of that set: one for a glob of up
//! to 63 tokens, 65 for the longest. The set is on the stack and gone when
//! the match returns, so nothing is kept between matches and no thread holds
//! memory for a glob it matched. A regex kept a search cache for each thread
//! that had used it, as large as the regex. In exchange a match is slower
//! than a regex with a warm cache: about twice as slow for a short URL, and
//! five times for a long one.
//!
//! The regex a glob was turned into before (`^…$`, with `[^/]*`, `.*` and
//! `.`) did not match `\n` with `?` or `**`. A URL from `http::Uri` never
//! has `\n`, so a glob matches the URLs that regex matched. The tests of this
//! module check that against `glob_to_regex`.

use super::MAX_PURGE_URL_BYTES;

/// The most tokens a glob can have. Every token takes at least one byte of
/// the glob, which is at most [`MAX_PURGE_URL_BYTES`] long.
const MAX_TOKENS: usize = MAX_PURGE_URL_BYTES;

// Positions and the indexes of sets are kept as `u16`.
const _: () = assert!(MAX_TOKENS < u16::MAX as usize);

/// The words of a set of positions at most: one bit for each token, and one
/// for the end of the glob.
const STATE_WORDS: usize = (MAX_TOKENS + 1).div_ceil(64);

/// A character that is not ASCII gets a set of its own when the glob has it
/// this many times. A character with fewer has its positions added one by one
/// for each time the URL has it, at most 15 steps. A glob has at most
/// `MAX_TOKENS / OWN_SET_FROM` (256) such sets; in practice fewer, as such a
/// character takes two bytes or more.
const OWN_SET_FROM: usize = 16;

/// One position of a glob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    /// A character that matches itself.
    Char(char),
    /// `?`: one character.
    AnyChar,
    /// `*`: any characters except `/`, or none.
    Segment,
    /// `**`: any characters, or none.
    AnyChars,
}

/// The tokens of `pattern`. Wildcards in a row are one wildcard, the widest
/// of them, so a wildcard is never followed by another one.
fn tokens(pattern: &str) -> Vec<Token> {
    let mut tokens: Vec<Token> = Vec::with_capacity(pattern.len());
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        let token = match c {
            '*' if chars.next_if_eq(&'*').is_some() => Token::AnyChars,
            '*' => Token::Segment,
            '?' => Token::AnyChar,
            c => Token::Char(c),
        };
        match (tokens.last_mut(), token) {
            (Some(last @ (Token::Segment | Token::AnyChars)), Token::Segment | Token::AnyChars) => {
                if token == Token::AnyChars {
                    *last = token;
                }
            }
            _ => tokens.push(token),
        }
    }
    tokens
}

/// Add position `p` to `set`.
fn insert(set: &mut [u64], p: usize) {
    set[p / 64] |= 1 << (p % 64);
}

/// Where the positions that accept a character are.
enum Accepting<'a> {
    /// In the set at this index in `sets`.
    Set(u16),
    /// In the first set, and at these positions of a rare character.
    Rare(&'a [(char, u16)]),
}

/// A purge glob, ready to be matched.
///
/// It takes one set of positions, 1 to 65 words, for each distinct ASCII
/// character it has and for each other character it has 16 times or more:
/// at most about 50 KB for a glob of 4 KiB sent in a `PURGE` request, which
/// can use the 92 printable ASCII characters other than `*` and `?`, at most
/// about 75 KB with any characters, and about 400 bytes for a glob such as
/// `/products/7/*`.
pub(super) struct PurgeGlob {
    /// The number of tokens. A URL matches when this position is reached at
    /// its end.
    len: usize,
    /// The number of words of a set of positions.
    words: usize,
    /// Sets of positions, `words` words each: the positions whose token
    /// accepts a character, and moves to the next position with it. The first
    /// set is for a character with no set of its own: the positions of `?`.
    sets: Box<[u64]>,
    /// The set of each ASCII character, as its index in `sets`.
    ascii: [u16; 128],
    /// The characters that are not ASCII and have a set of their own, sorted,
    /// with its index in `sets`.
    frequent: Box<[(char, u16)]>,
    /// The other characters that are not ASCII, with each of their positions,
    /// sorted.
    rare: Box<[(char, u16)]>,
    /// The positions of `*` and `**`: they accept a character other than `/`
    /// and stay where they are with it.
    wildcards: Box<[u64]>,
    /// The positions of `**`, which also accept `/`.
    any_chars: Box<[u64]>,
}

impl std::fmt::Debug for PurgeGlob {
    /// The size of the glob only: its sets can take thousands of words.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PurgeGlob")
            .field("tokens", &self.len)
            .field("words", &self.words)
            .finish_non_exhaustive()
    }
}

impl PurgeGlob {
    /// The glob `pattern`, or `None` if it is longer than
    /// [`MAX_PURGE_URL_BYTES`].
    pub(super) fn new(pattern: &str) -> Option<Self> {
        if pattern.len() > MAX_PURGE_URL_BYTES {
            return None;
        }
        let tokens = tokens(pattern);
        let len = tokens.len();
        let words = (len + 1).div_ceil(64);
        let mut any_char = vec![0; words];
        let mut wildcards = vec![0; words];
        let mut any_chars = vec![0; words];
        let mut chars = Vec::new();
        for (p, token) in tokens.iter().enumerate() {
            match *token {
                Token::Char(c) => chars.push((c, p as u16)),
                Token::AnyChar => insert(&mut any_char, p),
                Token::Segment => insert(&mut wildcards, p),
                Token::AnyChars => {
                    insert(&mut wildcards, p);
                    insert(&mut any_chars, p);
                }
            }
        }
        chars.sort_unstable();

        let mut sets = any_char.clone();
        let mut ascii = [0; 128];
        let mut frequent = Vec::new();
        let mut rare = Vec::new();
        for group in chars.chunk_by(|a, b| a.0 == b.0) {
            let c = group[0].0;
            if !c.is_ascii() && group.len() < OWN_SET_FROM {
                rare.extend_from_slice(group);
                continue;
            }
            // At most 128 ASCII sets and 256 others, after the first one.
            let index = (sets.len() / words) as u16;
            let mut set = any_char.clone();
            for &(_, p) in group {
                insert(&mut set, usize::from(p));
            }
            sets.extend_from_slice(&set);
            match u8::try_from(c) {
                Ok(byte) if c.is_ascii() => ascii[usize::from(byte)] = index,
                _ => frequent.push((c, index)),
            }
        }

        Some(Self {
            len,
            words,
            sets: sets.into(),
            ascii,
            frequent: frequent.into(),
            rare: rare.into(),
            wildcards: wildcards.into(),
            any_chars: any_chars.into(),
        })
    }

    /// The set at `index` in `sets`.
    fn set(&self, index: u16) -> &[u64] {
        let start = usize::from(index) * self.words;
        &self.sets[start..start + self.words]
    }

    /// The positions that accept `c`.
    fn accepting(&self, c: char) -> Accepting<'_> {
        if let Ok(byte) = u8::try_from(c) {
            if byte.is_ascii() {
                return Accepting::Set(self.ascii[usize::from(byte)]);
            }
        }
        if let Ok(i) = self.frequent.binary_search_by_key(&c, |&(f, _)| f) {
            return Accepting::Set(self.frequent[i].1);
        }
        let from = self.rare.partition_point(|&(r, _)| r < c);
        let to = from + self.rare[from..].partition_point(|&(r, _)| r == c);
        Accepting::Rare(&self.rare[from..to])
    }

    /// Add to `state` the position after each wildcard in it: a wildcard can
    /// match no character. Its next position is not a wildcard, so one step
    /// is enough.
    fn skip_wildcards(&self, state: &mut [u64]) {
        let mut carry = 0;
        for (word, wildcards) in state.iter_mut().zip(&*self.wildcards) {
            let entered = *word & wildcards;
            *word |= (entered << 1) | carry;
            carry = entered >> 63;
        }
    }

    /// Whether the glob matches the whole of `url`.
    #[cfg(test)]
    fn is_match(&self, url: &str) -> bool {
        self.run(url, false)
    }

    /// Whether the glob matches the path of `url` (before its first `?`), or
    /// the whole of it when it has a query. The path is the start of the URL,
    /// so both are found in one pass over it.
    pub(super) fn matches_path_or_url(&self, url: &str) -> bool {
        self.run(url, true)
    }

    /// Run the glob over `url`. With `or_path`, the URL also matches when the
    /// end of the glob is reached as its first `?` comes.
    fn run(&self, url: &str, or_path: bool) -> bool {
        if self.words == 1 {
            self.run_in_one_word(url, or_path)
        } else {
            self.run_in_words(url, or_path)
        }
    }

    /// [`Self::run`] for a glob of up to 63 tokens, with its positions in one
    /// word.
    fn run_in_one_word(&self, url: &str, mut in_path: bool) -> bool {
        let (wildcards, any_chars) = (self.wildcards[0], self.any_chars[0]);
        let end = 1 << self.len;
        let mut state = 1 | (1 & wildcards) << 1;
        for c in url.chars() {
            if in_path && c == '?' {
                if state & end != 0 {
                    return true;
                }
                in_path = false;
            }
            let accepting = match self.accepting(c) {
                Accepting::Set(index) => self.sets[usize::from(index)],
                Accepting::Rare(positions) => positions
                    .iter()
                    .fold(self.sets[0], |set, &(_, p)| set | 1 << p),
            };
            let staying = if c == '/' { any_chars } else { wildcards };
            let next = ((state & accepting) << 1) | (state & staying);
            if next == 0 {
                return false;
            }
            state = next | (next & wildcards) << 1;
        }
        state & end != 0
    }

    /// [`Self::run`] for a glob whose positions take several words.
    fn run_in_words(&self, url: &str, mut in_path: bool) -> bool {
        let words = self.words;
        let (end_word, end) = (self.len / 64, 1 << (self.len % 64));
        let mut state_words = [0; STATE_WORDS];
        let mut next_words = [0; STATE_WORDS];
        // Swapped as slices of the words in use, not as whole arrays.
        let mut state = &mut state_words[..words];
        let mut next = &mut next_words[..words];
        // The set of a character that is not ASCII and has none of its own.
        let mut built = [0; STATE_WORDS];
        state[0] = 1;
        self.skip_wildcards(state);

        for c in url.chars() {
            if in_path && c == '?' {
                if state[end_word] & end != 0 {
                    return true;
                }
                in_path = false;
            }
            let accepting = match self.accepting(c) {
                Accepting::Set(index) => self.set(index),
                Accepting::Rare(positions) => {
                    built[..words].copy_from_slice(self.set(0));
                    for &(_, p) in positions {
                        insert(&mut built, usize::from(p));
                    }
                    &built[..words]
                }
            };
            let staying = if c == '/' {
                &self.any_chars
            } else {
                &self.wildcards
            };

            let mut carry = 0;
            let mut reached = 0;
            for i in 0..words {
                let moving = state[i] & accepting[i];
                next[i] = (moving << 1) | carry | (state[i] & staying[i]);
                carry = moving >> 63;
                reached |= next[i];
            }
            if reached == 0 {
                return false;
            }
            self.skip_wildcards(next);
            std::mem::swap(&mut state, &mut next);
        }
        state[end_word] & end != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex::Regex;

    /// A small generator, so that the cases are the same on every run.
    struct Cases(u64);

    impl Cases {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }

        fn pick(&mut self, from: &[char]) -> char {
            from[self.below(from.len())]
        }

        /// A URL the glob `pattern` matches, then changed in one place half
        /// of the time.
        fn url_for(&mut self, pattern: &str, alphabet: &[char]) -> String {
            let mut url: Vec<char> = Vec::new();
            for token in tokens(pattern) {
                match token {
                    Token::Char(c) => url.push(c),
                    Token::AnyChar => url.push(self.pick(alphabet)),
                    Token::Segment => {
                        for _ in 0..self.below(4) {
                            match self.pick(alphabet) {
                                '/' => url.push('-'),
                                c => url.push(c),
                            }
                        }
                    }
                    Token::AnyChars => {
                        for _ in 0..self.below(4) {
                            url.push(self.pick(alphabet));
                        }
                    }
                }
            }
            if !url.is_empty() && self.below(2) == 0 {
                let at = self.below(url.len());
                match self.below(3) {
                    0 => url[at] = self.pick(alphabet),
                    1 => drop(url.remove(at)),
                    _ => url.insert(at, self.pick(alphabet)),
                }
            }
            url.into_iter().collect()
        }
    }

    /// The regex a glob was matched with before.
    fn regex(pattern: &str) -> Regex {
        Regex::new(&super::super::glob_to_regex(pattern)).expect("a glob is a valid regex")
    }

    /// Check the glob against its regex on `url`, and on its path and `url`
    /// together as a purge matches them. Returns whether `url` matched.
    fn assert_same(pattern: &str, url: &str) -> bool {
        let glob = PurgeGlob::new(pattern).expect("short");
        let regex = regex(pattern);
        let matched = glob.is_match(url);
        assert_eq!(
            matched,
            regex.is_match(url),
            "glob {pattern:?}, URL {url:?}"
        );
        let path = url.split_once('?').map_or(url, |(path, _)| path);
        assert_eq!(
            glob.matches_path_or_url(url),
            regex.is_match(path) || regex.is_match(url),
            "glob {pattern:?}, path or URL {url:?}"
        );
        matched
    }

    const PATTERN: [char; 12] = ['a', 'b', '/', '*', '*', '?', '.', '\\', '[', 'é', '語', '%'];
    const URL: [char; 11] = ['a', 'b', '/', '.', '\\', '[', 'é', '語', '?', '?', '*'];

    #[test]
    fn short_globs_match_what_their_regex_matched() {
        let mut cases = Cases(0x9e37_79b9_7f4a_7c15);
        let mut matched = 0;
        for _ in 0..4_000 {
            let len = cases.below(10);
            let pattern: String = (0..len).map(|_| cases.pick(&PATTERN)).collect();
            for _ in 0..5 {
                let url = cases.url_for(&pattern, &URL);
                matched += usize::from(assert_same(&pattern, &url));
                let len = cases.below(10);
                let url: String = (0..len).map(|_| cases.pick(&URL)).collect();
                matched += usize::from(assert_same(&pattern, &url));
            }
        }
        // Both answers come up often.
        assert!((8_000..32_000).contains(&matched), "{matched}");
    }

    /// Globs of more than 64 tokens, whose positions take several words, and
    /// globs with a character that is not ASCII 64 times or more.
    #[test]
    fn long_globs_match_what_their_regex_matched() {
        let mut cases = Cases(0x2545_f491_4f6c_dd1d);
        let mut matched = 0;
        for _ in 0..500 {
            let len = 60 + cases.below(700);
            let pattern: String = (0..len).map(|_| cases.pick(&PATTERN)).collect();
            for _ in 0..4 {
                let url = cases.url_for(&pattern, &URL);
                matched += usize::from(assert_same(&pattern, &url));
            }
        }
        assert!((750..1_750).contains(&matched), "{matched}");
    }

    #[test]
    fn a_character_that_is_not_ascii_has_a_set_of_its_own_from_16_times() {
        for (times, own) in [(15, 0), (16, 1), (64, 1)] {
            let pattern = format!("/{}*", "é".repeat(times));
            let glob = PurgeGlob::new(&pattern).unwrap();
            assert_eq!(
                (glob.frequent.len(), glob.rare.len()),
                (own, times * (1 - own))
            );
            for url in [
                format!("/{}", "é".repeat(times)),
                format!("/{}x", "é".repeat(times)),
                format!("/{}", "é".repeat(times - 1)),
                format!("/{}/x", "é".repeat(times)),
                format!("/{}e", "é".repeat(times - 1)),
            ] {
                assert_same(&pattern, &url);
            }
        }
    }

    #[test]
    fn the_longest_glob_matches_and_a_longer_one_is_refused() {
        let longest = "?".repeat(MAX_TOKENS);
        let glob = PurgeGlob::new(&longest).unwrap();
        assert_eq!(glob.words, STATE_WORDS);
        assert!(glob.is_match(&"a".repeat(MAX_TOKENS)));
        assert!(glob.is_match(&"é".repeat(MAX_TOKENS)));
        assert!(!glob.is_match(&"a".repeat(MAX_TOKENS - 1)));
        assert!(!glob.is_match(&"a".repeat(MAX_TOKENS + 1)));

        let many = format!("/{}", "*a".repeat(MAX_TOKENS / 2 - 1));
        let glob = PurgeGlob::new(&many).unwrap();
        assert!(glob.is_match(&format!("/{}", "a".repeat(MAX_TOKENS / 2 - 1))));
        assert!(glob.is_match(&format!("/{}", "ba".repeat(MAX_TOKENS))));
        assert!(!glob.is_match(&format!("/{}", "a".repeat(MAX_TOKENS / 2 - 2))));
        assert!(!glob.is_match(&format!("/{}b/", "a".repeat(MAX_TOKENS))));

        assert!(PurgeGlob::new(&"a".repeat(MAX_TOKENS + 1)).is_none());
        // Refused for its bytes, not its tokens.
        assert!(PurgeGlob::new(&"é".repeat(MAX_TOKENS / 2 + 1)).is_none());
    }

    #[test]
    fn wildcards_in_a_row_match_as_the_widest_of_them() {
        for (pattern, tokens_len) in [("/a**b", 4), ("/a***b", 4), ("/a*?*b", 6), ("/a* *b", 6)] {
            assert_eq!(tokens(pattern).len(), tokens_len, "{pattern}");
        }
        for url in ["/ab", "/a/b", "/axb", "/a/x/b", "/a", "/ab?x", "/a?b"] {
            assert_same("/a***b", url);
            assert_same("/a****b", url);
            assert_same("/a*****b", url);
            assert_same("/a*?*b", url);
        }
        assert!(PurgeGlob::new("/a***b").unwrap().is_match("/a/x/b"));
        assert!(!PurgeGlob::new("/a*b").unwrap().is_match("/a/b"));
    }

    /// A glob of 63 tokens has its positions and its end in one word; one of
    /// 64 needs two.
    #[test]
    fn globs_on_either_side_of_one_word_match_alike() {
        for len in [62, 63, 64, 65] {
            let pattern = format!("/{}*", "?".repeat(len - 2));
            let glob = PurgeGlob::new(&pattern).unwrap();
            assert_eq!(glob.words, (len + 1).div_ceil(64), "{len}");
            for url_len in [len - 3, len - 2, len - 1, len, len + 1] {
                for c in ['a', '/', 'é'] {
                    assert_same(&pattern, &format!("/{}", c.to_string().repeat(url_len - 1)));
                }
            }
        }
    }

    /// The path of a URL is matched as the URL reaches its first `?`, in one
    /// word and in several.
    #[test]
    fn a_glob_matches_the_path_or_the_whole_url() {
        for filler in [0, 70] {
            let x = "x".repeat(filler);
            for (glob, url, expected) in [
                (format!("/p{x}"), format!("/p{x}?a=1"), true),
                (format!("/p{x}*"), format!("/p{x}?a=1"), true),
                (format!("/p{x}?a=*"), format!("/p{x}?a=1"), true),
                (format!("/p{x}?b=*"), format!("/p{x}?a=1"), false),
                (format!("/p{x}"), format!("/q{x}?a=1"), false),
                (format!("/p{x}**"), format!("/p{x}x?a=1?b"), true),
                (format!("/p{x}?"), format!("/p{x}?"), true),
                (format!("/p{x}"), format!("/p{x}?"), true),
                (format!("/p{x}/"), format!("/p{x}?/"), false),
                // Up to a second `?` is neither the path nor the URL.
                (format!("/p{x}?a=1"), format!("/p{x}?a=1?b"), false),
            ] {
                let compiled = PurgeGlob::new(&glob).unwrap();
                assert_eq!(compiled.matches_path_or_url(&url), expected, "{glob} {url}");
                assert_same(&glob, &url);
            }
        }
    }

    #[test]
    fn an_empty_glob_matches_only_an_empty_url() {
        let glob = PurgeGlob::new("").unwrap();
        assert!(glob.is_match(""));
        assert!(!glob.is_match("/"));
        assert!(PurgeGlob::new("**").unwrap().is_match(""));
        assert!(PurgeGlob::new("*").unwrap().is_match(""));
        assert!(!PurgeGlob::new("?").unwrap().is_match(""));
    }
}
