/* [IMPL-DECISION G1464] The manifest of utf8codepage.nim as a program's resource, written
 * out here so that no build needs `windres`: resource type 24 (RT_MANIFEST), name 1 (of
 * the program itself), one language (0, neutral). Each of the three directories has one
 * entry; an offset with the highest bit leads to the next directory, the last one to the
 * data's place and length (PE format, ".rsrc"). */
__asm__(
    ".section .rsrc, \"dr\"\n"
    ".balign 8\n"
    "Lcn_res_type:\n"
    "  .long 0, 0\n"
    "  .short 0, 0, 0, 1\n"
    "  .long 24, 0x80000000 + (Lcn_res_name - Lcn_res_type)\n"
    "Lcn_res_name:\n"
    "  .long 0, 0\n"
    "  .short 0, 0, 0, 1\n"
    "  .long 1, 0x80000000 + (Lcn_res_language - Lcn_res_type)\n"
    "Lcn_res_language:\n"
    "  .long 0, 0\n"
    "  .short 0, 0, 0, 1\n"
    "  .long 0, Lcn_res_data - Lcn_res_type\n"
    "Lcn_res_data:\n"
    "  .rva Lcn_res_manifest\n"
    "  .long Lcn_res_end - Lcn_res_manifest, 0, 0\n"
    "Lcn_res_manifest:\n"
    "  .ascii \"<?xml version='1.0' encoding='UTF-8' standalone='yes'?>\\n\"\n"
    "  .ascii \"<assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>\\n\"\n"
    "  .ascii \"  <application xmlns='urn:schemas-microsoft-com:asm.v3'>\\n\"\n"
    "  .ascii \"    <windowsSettings>\\n\"\n"
    "  .ascii \"      <activeCodePage xmlns='http://schemas.microsoft.com/SMI/2019/WindowsSettings'>UTF-8</activeCodePage>\\n\"\n"
    "  .ascii \"    </windowsSettings>\\n\"\n"
    "  .ascii \"  </application>\\n\"\n"
    "  .ascii \"</assembly>\\n\"\n"
    "Lcn_res_end:\n"
    ".balign 8\n"
    ".text\n");
