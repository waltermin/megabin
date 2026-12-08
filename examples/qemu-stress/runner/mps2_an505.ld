/* Linker script for QEMU mps2-an505 (ARM Cortex-M33 SSE-200, Secure state) */
MEMORY {
    /* Secure ZBT SSRAM1 (code/flash) */
    FLASH : ORIGIN = 0x10000000, LENGTH = 4096K
    /* Secure ZBT SSRAM2+3 (RAM) */
    RAM   : ORIGIN = 0x38000000, LENGTH = 4096K
}

SECTIONS {
    .vector_table : ALIGN(4) {
        KEEP(*(.vector_table))
    } > FLASH

    .text : ALIGN(4) {
        *(.text .text.*)
    } > FLASH

    .rodata : ALIGN(4) {
        *(.rodata .rodata.*)
    } > FLASH

    .data : ALIGN(4) {
        __sdata = .;
        *(.data .data.*)
        . = ALIGN(4);
        __edata = .;
    } > RAM AT > FLASH
    __sidata = LOADADDR(.data);

    .bss (NOLOAD) : ALIGN(4) {
        __sbss = .;
        *(.bss .bss.*)
        *(.megabin.shared .megabin.shared.*)
        . = ALIGN(4);
        __ebss = .;
    } > RAM

    /* Top of initial MSP stack (64 KB main stack) */
    . = ALIGN(8);
    . += 65536;
    __stack_top = .;

    /DISCARD/ : {
        *(.ARM.exidx .ARM.exidx.*)
        *(.ARM.extab .ARM.extab.*)
    }
}
