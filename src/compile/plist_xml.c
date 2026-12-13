/* A strict, hand-written parser for the XML plist subset of Apple's trust-settings exports. The
 * input is untrusted: every read is bounds-checked, nesting is capped at PLIST_MAX_DEPTH, the
 * document at PLIST_MAX_BYTES, its nodes at PLIST_MAX_NODES, and anything outside the subset is
 * an error. No step is worse than O(n log n) in the document's size. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "plist_xml.h"

typedef struct {
  const uint8_t *p;
  size_t n, i;
  char *err;
  size_t errlen;
  int failed;
  int oom;          /* the failure was an allocation */
  size_t nodes;     /* values made so far */
} px;

static int bad(px *x, const char *msg) {
  if (!x->failed && x->err && x->errlen)
    snprintf(x->err, x->errlen, "plist byte %lu: %s", (unsigned long)x->i, msg);
  x->failed = 1;
  return -1;
}

static int oom(px *x) {
  if (!x->failed) x->oom = 1;
  return bad(x, "out of memory");
}

static int at(const px *x, const char *s) {
  size_t l = strlen(s);
  return x->n - x->i >= l && memcmp(x->p + x->i, s, l) == 0;
}

static int is_ws(int c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
static int is_alpha(int c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }

static void skip_ws(px *x) {
  while (x->i < x->n && is_ws(x->p[x->i])) x->i++;
}

/* At "<!--": past the matching "-->". "--" may not occur inside. */
static int skip_comment(px *x) {
  x->i += 4;
  for (;;) {
    if (x->n - x->i < 3) return bad(x, "unterminated comment");
    if (x->p[x->i] == '-' && x->p[x->i + 1] == '-') {
      if (x->p[x->i + 2] != '>') return bad(x, "\"--\" inside a comment");
      x->i += 3;
      return 0;
    }
    x->i++;
  }
}

/* Whitespace and comments. */
static int skip_misc(px *x) {
  for (;;) {
    skip_ws(x);
    if (!at(x, "<!--")) return 0;
    if (skip_comment(x)) return -1;
  }
}

/* An optional <?xml ...?> (only at the very start) and <!DOCTYPE ...> without an internal subset. */
static int prolog(px *x) {
  if (at(x, "<?xml") && x->n > 5 && is_ws(x->p[5])) {
    x->i = 5;
    for (;;) {
      if (x->n - x->i < 2) return bad(x, "unterminated <?xml");
      if (x->p[x->i] == '<') return bad(x, "\"<\" inside <?xml");
      if (x->p[x->i] == '?' && x->p[x->i + 1] == '>') { x->i += 2; break; }
      x->i++;
    }
  }
  if (skip_misc(x)) return -1;
  if (at(x, "<!DOCTYPE") && x->n - x->i > 9 && is_ws(x->p[x->i + 9])) {
    x->i += 9;
    for (;;) {
      int c;
      if (x->i >= x->n) return bad(x, "unterminated <!DOCTYPE");
      c = x->p[x->i];
      if (c == '>') { x->i++; break; }
      if (c == '[') return bad(x, "a DOCTYPE internal subset");
      if (c == '<') return bad(x, "\"<\" inside <!DOCTYPE");
      if (c == '"' || c == '\'') {
        x->i++;
        while (x->i < x->n && x->p[x->i] != c) x->i++;
        if (x->i >= x->n) return bad(x, "unterminated <!DOCTYPE");
      }
      x->i++;
    }
  }
  if (skip_misc(x)) return -1;
  if (at(x, "<?") || at(x, "<!")) return bad(x, "a declaration or processing instruction outside the subset");
  return 0;
}

/* A tag at x->i. name gets the element name (at most 15 letters); *closing for </name>, *empty
 * for <name/>. Attributes (name="value") are accepted only when attrs is set, and skipped. */
static int read_tag(px *x, char name[16], int *closing, int *empty, int attrs) {
  size_t k = 0;
  *closing = *empty = 0;
  if (x->i >= x->n || x->p[x->i] != '<') return bad(x, "expected a tag");
  x->i++;
  if (x->i < x->n && x->p[x->i] == '/') { *closing = 1; x->i++; }
  while (x->i < x->n && is_alpha(x->p[x->i])) {
    if (k == 15) return bad(x, "element name too long");
    name[k++] = (char)x->p[x->i++];
  }
  name[k] = '\0';
  if (!k) return bad(x, "expected an element name");
  for (;;) {
    size_t before = x->i; int q;
    skip_ws(x);
    if (x->i >= x->n) return bad(x, "unterminated tag");
    if (x->p[x->i] == '>') { x->i++; return 0; }
    if (!*closing && x->p[x->i] == '/') {
      if (x->n - x->i < 2 || x->p[x->i + 1] != '>') return bad(x, "expected \"/>\"");
      x->i += 2; *empty = 1; return 0;
    }
    if (*closing || !attrs) return bad(x, "unexpected text in a tag");
    if (x->i == before) return bad(x, "expected whitespace before an attribute");
    if (!is_alpha(x->p[x->i])) return bad(x, "expected an attribute name");
    while (x->i < x->n && (is_alpha(x->p[x->i]) || x->p[x->i] == '-' || x->p[x->i] == '_' || x->p[x->i] == ':'))
      x->i++;
    skip_ws(x);
    if (x->i >= x->n || x->p[x->i] != '=') return bad(x, "expected \"=\" in an attribute");
    x->i++;
    skip_ws(x);
    if (x->i >= x->n || (x->p[x->i] != '"' && x->p[x->i] != '\'')) return bad(x, "expected a quoted attribute value");
    q = x->p[x->i++];
    while (x->i < x->n && x->p[x->i] != q) {
      if (x->p[x->i] == '<' || x->p[x->i] == '&') return bad(x, "\"<\" or \"&\" in an attribute value");
      x->i++;
    }
    if (x->i >= x->n) return bad(x, "unterminated attribute value");
    x->i++;
  }
}

/* Expects </name>. */
static int expect_close(px *x, const char *name) {
  char got[16]; int closing, empty;
  if (!at(x, "</")) return bad(x, "expected a closing tag");
  if (read_tag(x, got, &closing, &empty, 0)) return -1;
  if (strcmp(got, name) != 0) return bad(x, "mismatched closing tag");
  return 0;
}

/* The raw text up to the next '<' (which must exist). */
static int raw_text(px *x, const uint8_t **t, size_t *tn) {
  size_t s = x->i;
  while (x->i < x->n && x->p[x->i] != '<') x->i++;
  if (x->i >= x->n) return bad(x, "unterminated element");
  *t = x->p + s; *tn = x->i - s;
  return 0;
}

/* key or string text, entity-decoded into a fresh NUL-terminated buffer. */
static int decoded_text(px *x, uint8_t **out, size_t *outn) {
  static const struct { const char *ent; char ch; } ents[] = {
    { "&amp;", '&' }, { "&lt;", '<' }, { "&gt;", '>' }, { "&quot;", '"' }, { "&apos;", '\'' },
  };
  const size_t nents = sizeof ents / sizeof ents[0];
  const uint8_t *t; size_t tn, i, k = 0, start = x->i; uint8_t *b;
  if (raw_text(x, &t, &tn)) return -1;
  if (!(b = malloc(tn + 1))) return oom(x);
  for (i = 0; i < tn;) {
    if (t[i] == '\0') { free(b); x->i = start + i; return bad(x, "a NUL byte in text"); }
    if (t[i] == '&') {
      size_t e, l = 0;
      for (e = 0; e < nents; e++) {
        l = strlen(ents[e].ent);
        if (tn - i >= l && memcmp(t + i, ents[e].ent, l) == 0) break;
      }
      if (e == nents) { free(b); x->i = start + i; return bad(x, "an entity outside the subset"); }
      b[k++] = (uint8_t)ents[e].ch; i += l;
      continue;
    }
    b[k++] = t[i++];
  }
  b[k] = '\0';
  *out = b; *outn = k;
  return 0;
}

static int b64val(int c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

/* data text: base64 with whitespace anywhere, in whole quads, '=' padding only at the end. */
static int data_text(px *x, uint8_t **out, size_t *outn) {
  const uint8_t *t; size_t tn, i, k = 0, q = 0, pad = 0, start = x->i; uint8_t *b; uint32_t acc = 0;
  int done = 0;   /* a padded quad ended the data */
  if (raw_text(x, &t, &tn)) return -1;
  if (!(b = malloc(tn / 4 * 3 + 3))) return oom(x);
  for (i = 0; i < tn; i++) {
    int v;
    if (is_ws(t[i])) continue;
    if (done) { free(b); x->i = start + i; return bad(x, "base64 after the padding"); }
    if (t[i] == '=') {
      if (q < 2) { free(b); x->i = start + i; return bad(x, "bad base64 padding"); }
      pad++;
    } else {
      if (pad || (v = b64val(t[i])) < 0) { free(b); x->i = start + i; return bad(x, "bad base64"); }
      acc = acc << 6 | (uint32_t)v;
    }
    if (++q == 4) {
      acc <<= 6 * pad;
      b[k++] = (uint8_t)(acc >> 16);
      if (pad < 2) b[k++] = (uint8_t)(acc >> 8);
      if (pad < 1) b[k++] = (uint8_t)acc;
      done = pad > 0;
      acc = 0; q = 0; pad = 0;
    }
  }
  if (q) { free(b); return bad(x, "base64 not in whole quads"); }
  *out = b; *outn = k;
  return 0;
}

/* integer: -?[0-9]+, within long long. */
static int integer_text(px *x, long long *v) {
  const unsigned long long maxp = 9223372036854775807ULL;
  const uint8_t *t; size_t tn, i = 0; int neg = 0; unsigned long long acc = 0, lim;
  if (raw_text(x, &t, &tn)) return -1;
  if (tn && t[0] == '-') { neg = 1; i = 1; }
  if (i == tn) return bad(x, "an empty integer");
  lim = neg ? maxp + 1 : maxp;
  for (; i < tn; i++) {
    unsigned d;
    if (t[i] < '0' || t[i] > '9') return bad(x, "a non-digit in an integer");
    d = (unsigned)(t[i] - '0');
    if (acc > (lim - d) / 10) return bad(x, "an integer out of range");
    acc = acc * 10 + d;
  }
  if (!neg) *v = (long long)acc;
  else if (acc == maxp + 1) *v = -(long long)maxp - 1;
  else *v = -(long long)acc;
  return 0;
}

static int ieq(const uint8_t *t, size_t tn, const char *w) {
  size_t i, l = strlen(w);
  if (tn != l) return 0;
  for (i = 0; i < l; i++) {
    int c = t[i];
    if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    if (c != w[i]) return 0;
  }
  return 1;
}

/* real: [+-]?(digits[.digits*]|.digits)([eE][+-]?digits)?, or nan, inf or infinity (any case,
 * inf and infinity signed or not). Kept as written, and its value in rval (by strtod, in the C
 * locale this program never leaves). */
static int real_text(px *x, uint8_t **out, size_t *outn, double *v) {
  const uint8_t *t; size_t tn, i = 0, s = 0, mant = 0; uint8_t *b; int special;
  if (raw_text(x, &t, &tn)) return -1;
  if (tn && (t[0] == '+' || t[0] == '-')) s = 1;
  special = (!s && ieq(t, tn, "nan")) || ieq(t + s, tn - s, "inf") || ieq(t + s, tn - s, "infinity");
  if (!special) {
    i = s;
    while (i < tn && t[i] >= '0' && t[i] <= '9') { i++; mant++; }
    if (i < tn && t[i] == '.') {
      i++;
      while (i < tn && t[i] >= '0' && t[i] <= '9') { i++; mant++; }
    }
    if (!mant) return bad(x, "a bad real");
    if (i < tn && (t[i] == 'e' || t[i] == 'E')) {
      size_t ed = 0;
      i++;
      if (i < tn && (t[i] == '+' || t[i] == '-')) i++;
      while (i < tn && t[i] >= '0' && t[i] <= '9') { i++; ed++; }
      if (!ed) return bad(x, "a bad real");
    }
    if (i != tn) return bad(x, "a bad real");
  }
  if (!(b = malloc(tn + 1))) return oom(x);
  memcpy(b, t, tn); b[tn] = '\0';
  *v = strtod((const char *)b, NULL);
  *out = b; *outn = tn;
  return 0;
}

/* date: YYYY-MM-DDTHH:MM:SSZ; kept as written. */
static int date_text(px *x, uint8_t **out, size_t *outn) {
  static const char shape[] = "dddd-dd-ddTdd:dd:ddZ";
  const uint8_t *t; size_t tn, i; uint8_t *b;
  if (raw_text(x, &t, &tn)) return -1;
  if (tn != sizeof shape - 1) return bad(x, "a bad date");
  for (i = 0; i < tn; i++)
    if (shape[i] == 'd' ? !(t[i] >= '0' && t[i] <= '9') : t[i] != (uint8_t)shape[i]) return bad(x, "a bad date");
  if (!(b = malloc(tn + 1))) return oom(x);
  memcpy(b, t, tn); b[tn] = '\0';
  *out = b; *outn = tn;
  return 0;
}

void plist_free(pl_node *n) {
  size_t i;
  if (!n) return;
  for (i = 0; i < n->n; i++) {
    plist_free(n->kids[i]);
    if (n->keys) free(n->keys[i]);
  }
  free(n->kids); free(n->keys); free(n->keylens); free(n->bytes);
  free(n);
}

/* Room for one more kid (and key, for a dict). */
static int grow(px *x, pl_node *nd, size_t *cap) {
  size_t nc; pl_node **nk; char **nkeys; size_t *nl;
  if (nd->n < *cap) return 0;
  nc = *cap ? *cap * 2 : 8;
  if (nc > ((size_t)-1) / 2 / sizeof(void *)) return bad(x, "too many elements");
  if (!(nk = realloc(nd->kids, nc * sizeof *nk))) return oom(x);
  nd->kids = nk;
  if (nd->type == PL_DICT) {
    if (!(nkeys = realloc(nd->keys, nc * sizeof *nkeys))) return oom(x);
    nd->keys = nkeys;
    if (!(nl = realloc(nd->keylens, nc * sizeof *nl))) return oom(x);
    nd->keylens = nl;
  }
  *cap = nc;
  return 0;
}

static pl_node *value(px *x, int depth);

/* Orders key indexes by length, then bytes, then index (so equal keys sort in document order). */
static char **sort_keys;
static size_t *sort_lens;
static int cmp_key(const void *a, const void *b) {
  size_t i = *(const size_t *)a, j = *(const size_t *)b; int c;
  if (sort_lens[i] != sort_lens[j]) return sort_lens[i] < sort_lens[j] ? -1 : 1;
  if ((c = memcmp(sort_keys[i], sort_keys[j], sort_lens[i])) != 0) return c;
  return i < j ? -1 : i > j;
}

/* A closed dict's duplicate keys are last-wins, as CF's XML parser has them (it sets each pair
 * with CFDictionarySetValue): of equal keys, only the last pair is kept, and the others (key and
 * value) are freed, so nothing downstream sees them. Sorted (an index, so the keys keep their
 * order) and scanned, O(n log n). The parser is single-threaded, as is this program. */
static int last_wins(px *x, pl_node *nd) {
  size_t *ix, i, k; unsigned char *drop; int any = 0;
  if (nd->n < 2) return 0;
  if (!(ix = malloc(nd->n * sizeof *ix))) return oom(x);
  if (!(drop = calloc(nd->n, 1))) { free(ix); return oom(x); }
  for (i = 0; i < nd->n; i++) ix[i] = i;
  sort_keys = nd->keys; sort_lens = nd->keylens;
  qsort(ix, nd->n, sizeof *ix, cmp_key);
  for (i = 1; i < nd->n; i++) {
    size_t a = ix[i - 1], b = ix[i];
    if (nd->keylens[a] == nd->keylens[b] && memcmp(nd->keys[a], nd->keys[b], nd->keylens[a]) == 0)
      drop[a] = 1, any = 1;   /* a < b: a is the earlier of the two */
  }
  free(ix);
  if (any) {
    for (i = 0, k = 0; i < nd->n; i++) {
      if (drop[i]) { plist_free(nd->kids[i]); free(nd->keys[i]); continue; }
      nd->kids[k] = nd->kids[i]; nd->keys[k] = nd->keys[i]; nd->keylens[k] = nd->keylens[i]; k++;
    }
    nd->n = k;
  }
  free(drop);
  return 0;
}

/* After <dict> or <array>: the members, through the closing tag. */
static int members(px *x, pl_node *nd, int depth) {
  size_t cap = 0;
  for (;;) {
    pl_node *kid; uint8_t *key = NULL; size_t keyn = 0;
    if (skip_misc(x)) return -1;
    if (at(x, "</")) {
      if (expect_close(x, nd->type == PL_DICT ? "dict" : "array")) return -1;
      return nd->type == PL_DICT ? last_wins(x, nd) : 0;
    }
    if (x->i >= x->n) return bad(x, "unterminated container");
    if (x->p[x->i] != '<') return bad(x, "text inside a container");
    if (nd->type == PL_DICT) {
      char name[16]; int closing, empty;
      if (read_tag(x, name, &closing, &empty, 0)) return -1;
      if (strcmp(name, "key") != 0) return bad(x, "expected <key> in a dict");
      if (empty) {
        if (!(key = malloc(1))) return oom(x);
        key[0] = '\0';
      } else if (decoded_text(x, &key, &keyn) || expect_close(x, "key")) {
        free(key); return -1;
      }
      if (skip_misc(x)) { free(key); return -1; }
      if (at(x, "</")) { free(key); return bad(x, "a key without a value"); }
    }
    if (!(kid = value(x, depth + 1))) { free(key); return -1; }
    if (grow(x, nd, &cap)) { plist_free(kid); free(key); return -1; }
    if (nd->type == PL_DICT) { nd->keys[nd->n] = (char *)key; nd->keylens[nd->n] = keyn; }
    nd->kids[nd->n++] = kid;
  }
}

/* One value, from its opening tag through its closing tag, at nesting depth. NULL on error. */
static pl_node *value(px *x, int depth) {
  char name[16]; int closing, empty, rc = 0; pl_node *nd;
  if (skip_misc(x)) return NULL;
  if (x->i >= x->n || x->p[x->i] != '<') { bad(x, "expected a value"); return NULL; }
  if (read_tag(x, name, &closing, &empty, 0)) return NULL;
  if (closing) { bad(x, "expected a value, not a closing tag"); return NULL; }
  if (++x->nodes > PLIST_MAX_NODES) {
    char m[64];
    snprintf(m, sizeof m, "more than %lu nodes", (unsigned long)PLIST_MAX_NODES);
    bad(x, m); return NULL;
  }
  if (!(nd = calloc(1, sizeof *nd))) { oom(x); return NULL; }
  if (!strcmp(name, "dict") || !strcmp(name, "array")) {
    nd->type = name[0] == 'd' ? PL_DICT : PL_ARRAY;
    if (depth > PLIST_MAX_DEPTH) rc = bad(x, "nested too deeply");
    else if (!empty) rc = members(x, nd, depth);
  } else if (!strcmp(name, "string")) {
    nd->type = PL_STRING;
    if (!empty) rc = (decoded_text(x, &nd->bytes, &nd->len) || expect_close(x, name)) ? -1 : 0;
  } else if (!strcmp(name, "data")) {
    nd->type = PL_DATA;
    if (!empty) rc = (data_text(x, &nd->bytes, &nd->len) || expect_close(x, name)) ? -1 : 0;
  } else if (!strcmp(name, "integer")) {
    nd->type = PL_INTEGER;
    if (empty) rc = bad(x, "an empty integer");
    else rc = (integer_text(x, &nd->ival) || expect_close(x, name)) ? -1 : 0;
  } else if (!strcmp(name, "real")) {
    nd->type = PL_REAL;
    if (empty) rc = bad(x, "an empty real");
    else rc = (real_text(x, &nd->bytes, &nd->len, &nd->rval) || expect_close(x, name)) ? -1 : 0;
  } else if (!strcmp(name, "date")) {
    nd->type = PL_DATE;
    if (empty) rc = bad(x, "an empty date");
    else rc = (date_text(x, &nd->bytes, &nd->len) || expect_close(x, name)) ? -1 : 0;
  } else if (!strcmp(name, "true") || !strcmp(name, "false")) {
    nd->type = name[0] == 't' ? PL_TRUE : PL_FALSE;
    if (!empty) rc = expect_close(x, name);
  } else {
    rc = bad(x, "an element outside the subset");
  }
  if (rc) { plist_free(nd); return NULL; }
  return nd;
}

int plist_parse(span xml, pl_node **root, char *err, size_t errlen) {
  px x; char name[16]; int closing, empty; pl_node *nd;
  memset(&x, 0, sizeof x);
  x.p = xml.p; x.n = xml.n; x.err = err; x.errlen = errlen;
  *root = NULL;
  if (err && errlen) err[0] = '\0';
  if (xml.n > PLIST_MAX_BYTES) { bad(&x, "document too large"); return -1; }
  if (prolog(&x)) goto fail;
  if (read_tag(&x, name, &closing, &empty, 1)) goto fail;
  if (closing || empty || strcmp(name, "plist") != 0) { bad(&x, "expected <plist>"); goto fail; }
  if (!(nd = value(&x, 1))) goto fail;
  if (skip_misc(&x) || expect_close(&x, "plist") || skip_misc(&x)) { plist_free(nd); goto fail; }
  if (x.i != x.n) { bad(&x, "text after </plist>"); plist_free(nd); goto fail; }
  *root = nd;
  return 0;
fail:
  return x.oom ? -2 : -1;
}

const pl_node *plist_dict_get(const pl_node *dict, const char *key) {
  size_t i, l = strlen(key);
  if (!dict || dict->type != PL_DICT) return NULL;
  for (i = 0; i < dict->n; i++)
    if (dict->keylens[i] == l && memcmp(dict->keys[i], key, l) == 0) return dict->kids[i];
  return NULL;
}
