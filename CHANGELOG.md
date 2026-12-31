# Changelog

Versions follow [semantic versioning](https://semver.org).

## 1.0.0

First version. A call between two programs of yours over any network: nobody else reads it, nobody changes it without being seen, and each end knows who is at the other.

### Keys

- Make the two keys of somebody in files, one that stays secret and one for the others, never over a key that is there: `new_key_files`.
- Read a public key from its file, with the name of its owner: `read_person`, `Person`.
- Sign with a key kept in a file, read again each time, or with one that you hold in memory: `OwnKey::from_file`, `OwnKey::in_memory`.
- Compare a public key by telephone, eight groups of four characters: `fingerprint`.
- Sign once or twice a day only: the keys of the day are kept beside the secret key, and `Caller::file_of_the_day` says where.

### Calling

- Call a program by its address and go no further unless the one you expect answers: `Caller::new`, `Caller::call`.
- Send the first word with the call, which saves a trip there and back: `Caller::call_and_say`.
- Try a call between two computers with the example program `stock`: `stock new-keys`, `stock warehouse`, `stock ask`.
- Give a call a time to begin, `Caller::within`, and sign the keys of the day before the first one: `Caller::prepare`.

### Answering

- Let in those of a list and nobody else, one call at a time: `Door::new`, `Door::let_in`.
- Keep the list where you like: a `Vec` of `Person`, a folder with a file for each, `PeopleInFolder`, or a function of yours, `People`.
- Ask during a long call whether somebody may still come in: `Door::still_lets_in`.
- Take many calls at once, a thread for each: `serve`.
- Choose how many calls are open, how many one person may have, and how many strangers may wait: `Server`, `most_calls`, `most_calls_of_one`, `most_strangers`.
- Stop a server from any thread and let its open calls go on, `stop_handle`, `Stop`, and count them: `calls_open`.

### During a call

- Say a word with bytes, and hear the one you wait for or whatever comes next: `say`, `hear`, `hear_any` of a `KnownPeer`.
- Take the next word if it comes within a time that you give: `KnownPeer::hear_within`.
- Refuse what was asked, with your reason: `decline`.
- Tell the other end that a long work goes on, so that it keeps waiting: `still_here`.
- Know how long ago a message was said, at most, before you obey an order that comes late: `said_ago`.
- Hang up once the other program has heard everything, or learn that it has not: `hang_up`.
- Choose how long a silent line is waited for, a minute unless you say otherwise: `KnownPeer::set_patience`.
- Know who is at the other end, `person`, and what seals the call, `cipher`: AES-256-GCM or ChaCha20-Poly1305, `Cipher`.
- Learn why a call did not begin or ended, a refusal, a silence or a cut, and whether your last words may have been heard: `CallError`, `may_have_been_heard`.
- Learn what is wrong with a file of keys, damaged, readable by others, or the wrong half: `KeyFileError`, `KeyFileProblem`.

### Over a stream of your own

- Hold the same call over anything that reads and writes, a Unix socket, a serial line or a tunnel: `Caller::call_on`, `Door::let_in_on`, `Line`.

### What protects it

- Open each call with a secret made of ML-KEM-768 and X25519 together: whoever has only recorded the call must break both to read it.
- Prove who each end is with keys of the day signed by SHRINCS, whose secret and public keys are `SecretKey` and `PublicKey`.
- Sign faster with the SHA-256 or AVX2 instructions of the processor, with the feature `fast-signatures`.

### Limits

- A message has a word of 255 bytes at most and one mebibyte of bytes at most: `MOST_WORD_BYTES`, `MOST_BYTES`.
- Both ends need this crate and the public key of each other: it does not talk with TLS, and a browser cannot use it.
- A call waits in a thread: there is no version for `async`.
- The clocks of the two computers must agree within ten hours.
- The beginning of a call takes 18,853 bytes, both ways together: `BYTES_OF_AN_EXCHANGE`.
- Rust 1.89 or later, on Linux, macOS and Windows, without `unsafe` code of its own: `fast-signatures` uses some, in another crate.
