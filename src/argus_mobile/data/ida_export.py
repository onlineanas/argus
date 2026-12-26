"""IDAPython: write imports and JNI entry points in the form the Ghidra phase uses.

Run by the Argus IDA phase as: idat -A -S"ida_export.py OUT.tsv" LIBRARY
"""

import ida_auto
import ida_nalt
import ida_pro
import idautils
import idc

ida_auto.auto_wait()
name = ida_nalt.get_root_filename()
with open(idc.ARGV[1], "a", encoding="utf-8") as out:
    for module in range(ida_nalt.get_import_module_qty()):
        ida_nalt.enum_import_names(module, lambda _ea, symbol, _ordinal: bool(out.write(f"{name}\timport\t{symbol}\n")) or True)
    for address in idautils.Functions():
        symbol = idc.get_func_name(address)
        if symbol.startswith("Java_") or symbol == "JNI_OnLoad":
            out.write(f"{name}\tjni\t{symbol}\n")
ida_pro.qexit(0)
