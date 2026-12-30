/* Arremon module entry point and descriptor (see abi.h for interfaces). */
#ifndef ARREMON_MODULE_H
#define ARREMON_MODULE_H

#include <arremon/abi.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The only exported symbol a module needs. The host passes its ABI version;
 * the module returns NULL if it cannot serve that host ABI. */
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t host_abi_major,
                                                   uint32_t host_abi_minor);

#ifdef __cplusplus
}
#endif
#endif /* ARREMON_MODULE_H */
