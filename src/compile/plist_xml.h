#ifndef COMPILE_PLIST_XML_H
#define COMPILE_PLIST_XML_H
#include <stddef.h>
#include "span.h"

/* A strict parser for the XML property-list subset that Apple's trust-settings exports use:
 * plist, dict, array, key, string, data (base64), integer, real, date, true and false. It
 * accepts an <?xml ...?> declaration, a <!DOCTYPE ...> without an internal subset, and
 * comments between elements. key and string text may hold &amp; &lt; &gt; &quot; &apos;;
 * data may hold whitespace. Anything else is an error, never a guess. A dict's duplicate keys
 * are last-wins, as in CF's XML parser: only the last pair is kept. */

enum pl_type { PL_DICT, PL_ARRAY, PL_STRING, PL_DATA, PL_INTEGER, PL_REAL, PL_DATE, PL_TRUE, PL_FALSE };

typedef struct pl_node pl_node;
struct pl_node {
  enum pl_type type;
  /* PL_STRING: the decoded text (NUL-terminated); PL_DATA: the decoded bytes; PL_REAL and
   * PL_DATE: the element's text, as written. len 0 when empty; then bytes is NULL for a
   * self-closing element (<string/>) but may be a NUL-terminated "" for an open and close pair
   * (<string></string>), so test len, never bytes. */
  uint8_t *bytes;
  size_t len;
  long long ival;        /* PL_INTEGER */
  double rval;           /* PL_REAL: the value (NaN or infinite for nan, inf and infinity) */
  size_t n;              /* PL_ARRAY: elements; PL_DICT: key/value pairs */
  char **keys;           /* PL_DICT: decoded, NUL-terminated, no two equal (last-wins) */
  size_t *keylens;       /* PL_DICT: each key's length (a key may hold no NUL, so strlen agrees) */
  pl_node **kids;        /* PL_ARRAY elements, or PL_DICT values (kids[i] belongs to keys[i]) */
};

/* Deepest nesting of dict and array accepted (the plist root is depth 1). */
#define PLIST_MAX_DEPTH 32
/* Most nodes (values of any type, the root included) accepted in one document. */
#define PLIST_MAX_NODES 1000000
/* Largest document accepted, in bytes. */
#define PLIST_MAX_BYTES ((size_t)64 << 20)

/* Parses xml into *root (free with plist_free). 0; or, with *root NULL and a message naming the
 * byte offset in err, -1 when xml is not a plist of the subset (or exceeds a cap), -2 when memory
 * ran out. */
int plist_parse(span xml, pl_node **root, char *err, size_t errlen);
void plist_free(pl_node *n);

/* The value for key in dict, or NULL (also when dict is not a PL_DICT). */
const pl_node *plist_dict_get(const pl_node *dict, const char *key);
#endif
