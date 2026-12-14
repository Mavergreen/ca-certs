#ifndef COMPILE_PEM_H
#define COMPILE_PEM_H
#include "span.h"
/* Calls cb with the DER of each CERTIFICATE block. Returns the count, or -1 on bad base64, a
 * missing END, a block with no data (nothing but whitespace between BEGIN and END), or trailing
 * non-whitespace inside a block. A nonzero cb return stops the walk and gives -1. Text outside
 * blocks is ignored. */
int pem_each_cert(span text, int (*cb)(span der, void *ctx), void *ctx);
#endif
