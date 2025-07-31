#ifndef CT_XML2JSON
#define CT_XML2JSON

#include <json-c/json.h>
json_object *parse_ct_xml_dump(char *xml);
json_object *parse_ct_xml_dump_exp(char *xml);

#endif