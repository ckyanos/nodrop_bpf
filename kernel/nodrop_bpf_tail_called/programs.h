/* Active NoDrop tail-called programs. */
/* The include list is emitted from nodrop_bpf_active_fillers.h. */

#include "macros.h"

#define NODROP_BPF_ACTIVE_EMIT_PROGRAM_INCLUDES
#include "../nodrop_bpf_active_fillers.h"
#undef NODROP_BPF_ACTIVE_EMIT_PROGRAM_INCLUDES

#undef NOD_BPF_EXACT_AUTOFILL_TAIL_PROG
#undef NOD_BPF_EXACT_TAIL_PROG
#undef NOD_BPF_EXIT_TAIL_PROG
#undef NOD_BPF_ENTER_TAIL_PROG
