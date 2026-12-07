# b64-command-decoder

A python script that scans a text file (a shell history, a log, whatever) for base64-looking blobs, decodes them, and flags the ones hiding sketchy commands.

Attackers love base64 because `echo YmFzaCAtaSA...| base64 -d | bash` doesn't look like anything in a log, until you decode it and it's a reverse shell. This script just does the decoding part automatically and checks the result against a small list of red flags.

## what it flags

- `curl`/`wget` piped into `bash` or `sh` - download and run, sight unseen
- `/dev/tcp` - bash's built-in reverse shell trick
- `chmod +x` on a dropped file
- `rm -rf`, `nc -e`

Anything that decodes to boring text (like "hello world") gets reported as harmless, and strings that aren't really base64 text (hashes, random ids) are skipped.

## run it

```
python3 b64_decoder.py sample-history.txt
```

## the sample

`sample-history.txt` is a made-up shell history, not from a real machine. Three nasty encoded commands mixed into normal ones, plus one harmless encoded string. `example-output.txt` is the real output - 4 decodable blobs, 3 flagged.

## what I learned

- base64 is encoding, not encryption. it hides things from a quick glance, not from anyone who tries
- the pipe to `base64 -d | bash` is the loudest part of the whole attack
- pattern matching after decoding beats trying to recognize the encoded form

## limits

- only catches base64 that decodes to readable text, not gzip+base64 chains
- red flag list is short on purpose, it's a starter not a product
- double-encoded stuff would need a second pass, it doesn't loop
