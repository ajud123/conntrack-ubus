#include "conntrack_json_converter.h"
#include <libxml2/libxml/parser.h>
#include <json-c/json.h>
#include <libxml/tree.h>
#include <string.h>

static void iterate_attributes(xmlNode *node, json_object *attr_jobj)
{
	for (xmlAttr *attr = node->properties; attr; attr = attr->next) {
		if (attr->type == XML_ATTRIBUTE_NODE) {
			xmlChar *value	     = xmlGetProp(node, attr->name);
			json_object *attrVal = json_object_new_string((const char *)value);
			xmlFree(value);

			char *attrName = calloc(strlen((const char *)attr->name) + 2, sizeof(char));
			attrName[0]    = '@';
			strcpy(attrName + 1, (const char *)attr->name);
			json_object_object_add(attr_jobj, (const char *)attrName, attrVal);
			free(attrName);
		}
	}
}

void xml2jsonc_convert_elements(xmlNode *anode, json_object *jobj)
{
	xmlNode *cur_node     = NULL;
	json_object *cur_jobj = NULL;
	json_object *cur_jstr = NULL;

	for (cur_node = anode; cur_node; cur_node = cur_node->next) {
		if (cur_node->type == XML_ELEMENT_NODE) {
			cur_jobj = json_object_new_object();
			iterate_attributes(cur_node, cur_jobj);
			if (xmlChildElementCount(cur_node) == 0) {
				/* JSON string object */
				cur_jstr = json_object_new_string((const char *)xmlNodeGetContent(cur_node));
				json_object_object_add(jobj, (const char *)cur_node->name, cur_jstr);
			} else {
				/* JSON object */
				xml2jsonc_convert_elements(cur_node->children, cur_jobj);
				json_object_object_add(jobj, (const char *)cur_node->name, cur_jobj);
			}
		}
	}
}

static void iterate_metas(xmlNode *flow_node, json_object *meta_arr)
{
	for (xmlNode *meta_node = flow_node->children; meta_node; meta_node = meta_node->next) {
		json_object *meta_jobj = json_object_new_object();

		iterate_attributes(meta_node, meta_jobj);

		xml2jsonc_convert_elements(meta_node->children, meta_jobj);
		json_object_array_add(meta_arr, meta_jobj);
	}
}

static void convert_flows(xmlNode *anode, json_object *jobj, int exp)
{
	xmlNode *flow_node = NULL;
	for (flow_node = anode->children; flow_node; flow_node = flow_node->next) {
		if (flow_node->type != XML_ELEMENT_NODE)
			continue;
		if (!exp) {
			json_object *meta_arr = json_object_new_array();
			iterate_metas(flow_node, meta_arr);
			json_object_array_add(jobj, meta_arr);
		} else {
			json_object *flow_jobj = json_object_new_object();
        		iterate_attributes(flow_node, flow_jobj);
        		xml2jsonc_convert_elements(flow_node->children, flow_jobj);
			json_object_array_add(jobj, flow_jobj);
		}
	}
}

json_object *parse_ct_xml_dump_exp(char *xml)
{
	xmlDoc *doc	     = xmlReadDoc((const unsigned char *)xml, NULL, NULL, 0);
	json_object *jobj    = json_object_new_array();
	xmlNode *rootElement = xmlDocGetRootElement(doc);
	convert_flows(rootElement, jobj, 1);
	xmlFreeDoc(doc);
	return jobj;
}

json_object *parse_ct_xml_dump(char *xml)
{
	xmlDoc *doc	     = xmlReadDoc((const unsigned char *)xml, NULL, NULL, 0);
	json_object *jobj    = json_object_new_array();
	xmlNode *rootElement = xmlDocGetRootElement(doc);
	convert_flows(rootElement, jobj, 0);
	xmlFreeDoc(doc);
	return jobj;
}
