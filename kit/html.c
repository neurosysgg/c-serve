#include "html.h"

#define TAG(name, flags) const CSERVE_TAG cserve_tag_##name = {#name, flags};
CSERVE_HTML_TAGS(TAG)
#define ATTR(id, name, is_url)                                                 \
  const CSERVE_ATTR cserve_attr_##id = {name, is_url};
CSERVE_HTML_ATTRS(ATTR)
