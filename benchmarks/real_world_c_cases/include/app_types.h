#ifndef APP_TYPES_H
#define APP_TYPES_H

#include "base_limits.h"

#define NAME_LEN ((BASE_LEN * 2) - EXTRA_PAD)
#define LABEL_LEN ((BASE_LEN / 2) + 8)
#define TAG_LEN (BASE_LEN + 12)

typedef struct {
    char name[NAME_LEN];
    char tag[TAG_LEN];
} Config;

typedef struct {
    int id;
    Config cfg;
} Context;

typedef struct {
    int key;
    char label[LABEL_LEN];
} TableEntry;

#endif
