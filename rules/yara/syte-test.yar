// In-house test rule: the EICAR anti-malware test file.
// Author: Syte contributors
// Source: in-house
// License: MIT OR Apache-2.0
//
// Matches a file of at most 128 bytes that starts with the 68-byte EICAR
// test string. The string is split in two patterns so that this file is
// not itself a test file. The scanner reads ELF files and scripts only
// (docs/architecture/YARA.md, section 4): give a test file a script name
// suffix, for example eicar.sh.

rule eicar_test_file
{
    meta:
        description = "EICAR anti-malware test file"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"

    strings:
        $head = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
        $tail = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    condition:
        filesize <= 128 and $head at 0 and $tail at 28
}
