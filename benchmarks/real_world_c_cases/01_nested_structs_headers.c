#include <stdio.h>
#include <string.h>
#include "app_types.h"

void update_ctx_name(Context *ctx, const char *src) {
    /* NAME_LEN = (20 * 2) - 4 = 36 */
    strcpy(ctx->cfg.name, src);
}

void update_table_label(TableEntry *table, int i, const char *lbl) {
    /* LABEL_LEN = (20 / 2) + 8 = 18 */
    sprintf(table[i].label, "%s", lbl);
}

void update_ctx_tag_safe(Context *ctx, const char *tag) {
    /* TAG_LEN = 20 + 12 = 32; already safely bounded */
    snprintf(ctx->cfg.tag, sizeof(ctx->cfg.tag), "%s", tag);
}
