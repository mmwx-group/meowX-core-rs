use super::*;

#[test]
fn test_split_string_piece() {
    use SplitResult::*;
    use WhitespaceHandling::*;
    struct Case {
        input: &'static [u8],
        delimiter: &'static [u8],
        whitespace: WhitespaceHandling,
        result: SplitResult,
        set: &'static [&'static [u8]],
        substring: &'static [&'static [u8]],
    }
    let cases = [
        Case {
            input: b"",
            delimiter: b",",
            whitespace: KeepWhitespace,
            result: SplitWantAll,
            set: &[],
            substring: &[b""],
        },
        Case {
            input: b",,",
            delimiter: b",",
            whitespace: KeepWhitespace,
            result: SplitWantAll,
            set: &[b"", b"", b""],
            substring: &[b"", b"", b""],
        },
        Case {
            input: b" \t",
            delimiter: b"",
            whitespace: TrimWhitespace,
            result: SplitWantNonempty,
            set: &[],
            substring: &[b" \t"],
        },
        Case {
            input: b" \x0bA\r\n\t\x0c\r\nB\nC\r",
            delimiter: b"\r\n",
            whitespace: TrimWhitespace,
            result: SplitWantNonempty,
            set: &[b"A", b"B", b"C"],
            substring: &[b"A", b"B\nC"],
        },
        Case {
            // U+00A0 is not ASCII whitespace.
            input: b"\xc2\xa0X \n",
            delimiter: b" ",
            whitespace: TrimWhitespace,
            result: SplitWantNonempty,
            set: &[b"\xc2\xa0X"],
            substring: &[b"\xc2\xa0X"],
        },
        Case {
            input: b"a\xff\xef\xbf\xbdb",
            delimiter: b"\xff",
            whitespace: KeepWhitespace,
            result: SplitWantAll,
            set: &[b"a", b"\xef\xbf\xbdb"],
            substring: &[b"a", b"\xef\xbf\xbdb"],
        },
        Case {
            input: b"aba",
            delimiter: b"ab",
            whitespace: KeepWhitespace,
            result: SplitWantAll,
            set: &[b"", b"", b"", b""],
            substring: &[b"", b"a"],
        },
    ];
    for tc in cases {
        let got = split_string_piece(tc.input, tc.delimiter, tc.whitespace, tc.result);
        assert!(
            got == tc.set,
            "SplitStringPiece({:?}, {:?}) = {:?}, want {:?}",
            tc.input,
            tc.delimiter,
            got,
            tc.set
        );
        let got =
            split_string_piece_using_substr(tc.input, tc.delimiter, tc.whitespace, tc.result);
        assert!(
            got == tc.substring,
            "SplitStringPieceUsingSubstr({:?}, {:?}) = {:?}, want {:?}",
            tc.input,
            tc.delimiter,
            got,
            tc.substring
        );
    }
}

#[test]
fn test_trim_whitespace_ascii() {
    use TrimPositions::*;
    let cases: [(TrimPositions, &[u8]); 4] = [
        (TrimNone, b"\t\r a \x0b"),
        (TrimLeading, b"a \x0b"),
        (TrimTrailing, b"\t\r a"),
        (TrimAll, b"a"),
    ];
    for (positions, want) in cases {
        let got = trim_whitespace_ascii(b"\t\r a \x0b", positions);
        assert!(
            got == want,
            "positions {} = {:?}, want {:?}",
            positions as u8,
            got,
            want
        );
    }
}
