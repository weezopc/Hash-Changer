# drvhash

changes the sha256 hash of a signed windows driver without breaking its authenticode signature

## what it actually does

authenticode doesnt hash the whole pe file it skips the optional header checksum the security directory entry and the `WIN_CERTIFICATE` blob itself inside that pkcs7 container `SignerInfo` also has an `unauthenticatedAttributes` set (`0xA1`) meant for stuff added after signing like timestamps or nested signatures

when you pick a `.sys` file this tool parses the pe headers and the asn1 der signature checks that its not sealed (`2.4.2` / `2.4.3`) and inserts a random 16 byte `OCTET STRING` under a custom oid (`1.3.6.1.4.1.55555.1`) inside `unauthenticatedAttributes` if that attribute is already there from an earlier run it swaps the bytes in place instead of stacking more data so the file size stays the same

after updating the der lengths and 8 byte padding it recalculates the pe checksum with `CheckSumMappedFile` (because the kernel loader checks it on `.sys` files) and verifies the temp output with `WinVerifyTrust` before replacing the file

if the driver has a `WDKTestCert` outer layer wrapping a nested signature (`1.3.6.1.4.1.311.2.4.1`) it drops the test cert layer and promotes the nested signature to primary

## limits

- only works on drivers with an embedded `WIN_CERTIFICATE` unsigned or catalog-only (`.cat`) files wont work
- refuses files that use authenticode sealing
- only the full file sha256 changes the authentihash and page hashes stay the exact same so anything checking authentihash like windows vulnerable driver blocklists or wdac will still match the binary

## usage

run `drvhash.exe` it prints `looking for driver` and opens a file picker for `.sys` files once you pick one it clears the console runs through the steps and prints `succesfully changed hash`

## FORK FOR SUPPORT
