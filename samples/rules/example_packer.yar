rule packed_upx_binary : packer
{
    meta:
        author = "Rumais PP"
        description = "Detects binaries packed with UPX based on section names and header patterns"
        date = "2026-11-30"
        reference = "https://upx.github.io/"
        severity = "medium"

    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx2 = "UPX2" ascii
        $upx_sig = "UPX!" ascii
        $section_upx = ".UPX" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        ($upx_sig or (2 of ($upx*) and $section_upx))
}

rule packed_generic_entropy : packer suspicious
{
    meta:
        author = "Rumais PP"
        description = "Detects PE files with characteristics of packed or encrypted executables"
        date = "2026-11-30"
        severity = "low"
        hash = "n/a"

    strings:
        $mz = "MZ"
        $pe = "PE"
        $text = ".text" ascii
        $upx = "UPX" ascii
        $aspack = ".aspack" ascii
        $themida = "Themida" ascii

    condition:
        $mz at 0 and
        $pe and
        filesize < 10MB and
        (
            not $text or
            1 of ($upx, $aspack, $themida)
        )
}
