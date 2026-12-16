//! Replay an EDK2 confidential computing event log with one SHA-384 bank.
//! The log digest must also match an independently approved boot reference.
use crate::MAX_CCEL;
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha384};

fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (a, b) = input.split_at_checked(n).context("truncated CCEL")?;
    *input = b;
    Ok(a)
}

fn u32le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("fixed CCEL field"))
}

pub fn replay(mut raw: &[u8]) -> Result<([String; 4], usize)> {
    ensure!(raw.len() <= MAX_CCEL, "oversized CCEL");
    let head = take(&mut raw, 32)?;
    ensure!(
        u32le(&head[..4]) <= 1 && u32le(&head[4..8]) == 3 && head[8..28] == [0; 20],
        "invalid CCEL spec event"
    );
    let spec = take(&mut raw, u32le(&head[28..32]) as usize)?;
    ensure!(
        spec.len() >= 33
            && spec.starts_with(b"Spec ID Event03\0")
            && spec[24..32] == [1, 0, 0, 0, 12, 0, 48, 0]
            && spec.len() == 33 + usize::from(spec[32]),
        "unsupported CCEL spec, vendor data or digest bank"
    );
    let mut regs = [[0u8; 48]; 4];
    let mut count = 0;
    let mut measured = false;
    while let Some(&first) = raw.first() {
        // Valid MR indices are 1 through 4. Only uniform trailing padding is permitted.
        if matches!(first, 0 | 0xff) {
            ensure!(raw.iter().all(|b| *b == first), "invalid CCEL padding");
            break;
        }
        let rec = take(&mut raw, 66)?;
        let index = u32le(&rec[..4]);
        ensure!(
            (1..=4).contains(&index) && rec[8..14] == [1, 0, 0, 0, 12, 0],
            "unsupported RTMR event"
        );
        take(&mut raw, u32le(&rec[62..66]) as usize)?;
        if u32le(&rec[4..8]) != 3 {
            let dst = &mut regs[index as usize - 1];
            *dst = Sha384::new()
                .chain_update(*dst)
                .chain_update(&rec[14..62])
                .finalize()
                .into();
            measured = true;
        }
        count += 1;
    }
    ensure!(measured, "no measured CCEL event");
    Ok((regs.map(hex::encode), count))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        let mut stream = vec![0; 32 + 33];
        stream[0] = 1;
        stream[4] = 3;
        stream[28] = 33;
        stream[32..48].copy_from_slice(b"Spec ID Event03\0");
        stream[56..64].copy_from_slice(&[1, 0, 0, 0, 12, 0, 48, 0]);
        for (idx, kind, byte) in [(1, 4, 5), (2, 3, 7), (1, 5, 9)] {
            let mut event = [0; 66];
            event[0] = idx;
            event[4] = kind;
            event[8] = 1;
            event[12] = 12;
            event[14..62].fill(byte);
            stream.extend(event);
        }
        stream
    }

    #[test]
    fn extends_in_order_and_excludes_no_action() {
        let log = sample();
        let (regs, count) = replay(&log).unwrap();
        assert_eq!(count, 3);
        let first = Sha384::new()
            .chain_update([0; 48])
            .chain_update([5; 48])
            .finalize();
        let expected = Sha384::new()
            .chain_update(first)
            .chain_update([9; 48])
            .finalize();
        assert_eq!(regs[0], hex::encode(expected));
        assert_eq!(
            regs[1..],
            ["00".repeat(48), "00".repeat(48), "00".repeat(48)]
        );
        for pad in [0, 0xff] {
            let mut padded = log.clone();
            padded.resize(MAX_CCEL, pad);
            assert_eq!(replay(&padded).unwrap().0, regs);
            padded[MAX_CCEL - 1] = 1;
            assert!(replay(&padded).is_err());
        }
    }

    #[test]
    fn rejects_incomplete_or_inconsistent_logs_without_panics() {
        let log = sample();
        for length in 0..log.len() {
            if ![131, 197].contains(&length) {
                assert!(replay(&log[..length]).is_err(), "prefix {length}");
            }
        }
        for (at, value) in [
            (0, 2),
            (4, 1),
            (8, 1),
            (31, 0xff),
            (60, 11),
            (64, 1),
            (65, 5),
            (73, 2),
            (77, 11),
            (130, 0xff),
        ] {
            let mut invalid = log.clone();
            invalid[at] = value;
            assert!(replay(&invalid).is_err(), "mutation at {at}");
        }
        let mut empty = log;
        empty[69] = 3;
        empty[201] = 3;
        assert!(replay(&empty).is_err());
        assert!(replay(&vec![0; MAX_CCEL + 1]).is_err());
    }
}
