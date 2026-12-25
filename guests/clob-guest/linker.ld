/* Rendered from a16z/jolt@708e6a0519e372065b0f504e31c85fb7fe5b5bba src/linker.ld.template
 * for pure no_std RV64IMAC guests with:
 *   MEMORY_ORIGIN = 0x80000000
 *   MEMORY_SIZE   = 32M
 *   STACK_SIZE    = 131072  (128 KiB)
 *   HEAP_SIZE     = 524288  (512 KiB)
 *   EMIT_UNWIND_TABLES = false
 */
OUTPUT_ARCH(riscv)
ENTRY(__jolt_start)
ASSERT(DEFINED(__jolt_start), "jolt-sdk is incompatible with this linker script")

MEMORY
{
    RAM (rwx) : ORIGIN = 0x80000000, LENGTH = 32M
}

__heap_size = 524288;
__stack_size = 131072;
__stack_canary_size = 128;

PHDRS
{
    text PT_LOAD FLAGS(5);        /* R-X */
    rodata PT_LOAD FLAGS(4);      /* R-- */
    data PT_LOAD FLAGS(6);        /* RW- */
    tls PT_TLS;
}

SECTIONS
{
    . = 0x80000000;
    PROVIDE_HIDDEN(__ehdr_start = .);

    .text : {
        *(.text.jolt_boot)
        *(.text.boot)
        *(.text .text.*)
        . = ALIGN(4);
    } > RAM : text

    .rodata : {
        . = ALIGN(8);
        __jolt_memory_layout = .;
        QUAD(__global_pointer$)
        QUAD(__stack_top)
        QUAD(__heap_start)
        QUAD(__heap_end)
        *(.rodata .rodata.*)
        *(.srodata .srodata.*)
        . = ALIGN(8);
    } > RAM : rodata

    /DISCARD/ : {
        *(.eh_frame)
        *(.eh_frame.*)
        *(.eh_frame_hdr)
        *(.comment)
    }

    .init_array : {
        PROVIDE_HIDDEN(__init_array_start = .);
        KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*)))
        KEEP(*(.init_array))
        PROVIDE_HIDDEN(__init_array_end = .);
    } > RAM : data

    .fini_array : {
        PROVIDE_HIDDEN(__fini_array_start = .);
        KEEP(*(SORT_BY_INIT_PRIORITY(.fini_array.*)))
        KEEP(*(.fini_array))
        PROVIDE_HIDDEN(__fini_array_end = .);
    } > RAM : data

    .data : {
        *(.data .data.*)
        *(.got .got.*)
        PROVIDE(__sdata_start = .);
        *(.sdata .sdata.*)
        . = ALIGN(8);
    } > RAM : data

    PROVIDE(__global_pointer$ = __sdata_start + 0x800);

    .tdata : ALIGN(16) {
        PROVIDE_HIDDEN(__tdata_start = .);
        *(.tdata .tdata.*)
        . = . + 8;
        PROVIDE_HIDDEN(__tdata_end = .);
    } > RAM : data : tls

    .tbss : ALIGN(16) {
        PROVIDE_HIDDEN(__tbss_start = .);
        *(.tbss .tbss.*)
        *(.tcommon)
        . = . + 8;
        PROVIDE_HIDDEN(__tbss_end = .);
    } > RAM : data : tls

    .bss : {
        PROVIDE(__bss_start = .);
        *(.bss .bss.*)
        *(COMMON)
        *(.sbss .sbss.*)
        . = ALIGN(8);
        PROVIDE(__bss_end = .);
    } > RAM : data

    __memory_start = ORIGIN(RAM);
    __ram_start = __memory_start;
    __program_end = __bss_end;

    ASSERT(__program_end <= ORIGIN(RAM) + LENGTH(RAM), "image does not fit in RAM")

    . = ALIGN(8);
    __stack_bottom = .;
    . = . + __stack_canary_size;
    . = . + __stack_size;
    __stack_top = .;

    . = ALIGN(8);
    __heap_start = .;
    . = . + __heap_size;
    __heap_end = .;

    __memory_end = .;
    __ram_end = .;
}
