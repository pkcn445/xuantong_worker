ENTRY(sc_entry)
SECTIONS
{
  . = 0;
  .text : {
    *(.text.sc_entry)
    *(.text*)
  }
  .rodata : {
    *(.rodata*)
  }
  .data : {
    *(.data*)
  }
  /DISCARD/ : {
    *(.eh_frame*)
    *(.comment*)
    *(.note*)
    *(.debug*)
    *(.bss*)
    *(.tls*)
  }
}
