MEMORY {
    FLASH : ORIGIN = 0x10000000, LENGTH = 4096K
    SRAM  : ORIGIN = 0x20000000, LENGTH = 520K
}

SECTIONS {
    .start_block : ALIGN(4) {
        KEEP(*(.start_block))
    } > FLASH

    .boot_info : ALIGN(4) {
        KEEP(*(.boot_info))
    } > FLASH

    .bi_entries : ALIGN(4) {
        __bi_entries_start = .;
        KEEP(*(.bi_entries))
        __bi_entries_end = .;
    } > FLASH

    .text : ALIGN(4) {
        *(.text .text.*)
    } > FLASH

    .rodata : ALIGN(4) {
        *(.rodata .rodata.*)
    } > FLASH

    /* Shared & custom-section RAM (NO isolated per-task .data/.bss!) */
    .megabin.shared (NOLOAD) : ALIGN(4) {
        *(.megabin.shared .megabin.shared.*)
    } > SRAM

    .dma_shared (NOLOAD) : ALIGN(4) {
        *(.dma_shared .dma_shared.*)
    } > SRAM

    /* Keep any unexpected .data/.bss visible so our audit can assert size == 0 */
    .data : ALIGN(4) {
        __sdata = .;
        *(.data .data.*)
        __edata = .;
    } > SRAM AT > FLASH
    __sidata = LOADADDR(.data);

    .bss (NOLOAD) : ALIGN(4) {
        *(.bss .bss.*)
    } > SRAM

    /* Example RTOS task stack sizing directly using SHN_ABS statics-size symbols! */
    .stack_sensor (NOLOAD) : ALIGN(32) {
        __stack_sensor_bottom = .;
        . += 1024 + __megabin_statics_size_task_sensor;
        . = ALIGN(32);
        __stack_sensor_top = .;
    } > SRAM

    .stack_supervisor (NOLOAD) : ALIGN(32) {
        __stack_supervisor_bottom = .;
        . += 512 + __megabin_statics_size_task_supervisor_entry;
        . = ALIGN(32);
        __stack_supervisor_top = .;
    } > SRAM

    /DISCARD/ : {
        *(.ARM.exidx .ARM.exidx.*)
        *(.ARM.extab .ARM.extab.*)
    }
}
