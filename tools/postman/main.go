// Command postman writes the Postman collection of the Management API,
// api/postman/collection.json, from the contract (api/openapi.yaml and the
// token endpoint of api/oidc.yaml) and the test steps in
// api/postman/scenario.yaml. Run it with `make postman`; a test refuses a
// collection that is not up to date.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	dir        = "api/postman/"
	outputFile = dir + "collection.json"
)

func main() {
	b, err := generate(os.DirFS("."))
	if err == nil {
		err = os.WriteFile(outputFile, b, 0o644) // #nosec G306 -- a committed file
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "postman:", err)
		os.Exit(1)
	}
}

type object = map[string]any

// step is a request of scenario.yaml with what must be true of its answer.
type step struct {
	Name string `yaml:"name"`
	// Op is the operation in the contract; else Request is "METHOD url".
	Op      string            `yaml:"op"`
	Request string            `yaml:"request"`
	Path    map[string]string `yaml:"path"` // values of the path's parameters
	Query   map[string]string `yaml:"query"`
	Headers map[string]string `yaml:"headers"` // an empty value leaves a header out
	Token   *string           `yaml:"token"`   // a variable; default access_token, "" for none
	Body    any               `yaml:"body"`
	Form    map[string]string `yaml:"form"`
	// Browser sends and keeps the cookies of the person at the browser, and
	// does not follow redirects.
	Browser bool              `yaml:"browser"`
	Set     map[string]string `yaml:"set"`    // variables, before the script
	Before  string            `yaml:"before"` // a file in scripts/ to run first
	// The answer: its status, the code of a problem, members to keep as
	// variables, and more checks in JavaScript.
	Status int               `yaml:"status"`
	Code   string            `yaml:"code"`
	Save   map[string]string `yaml:"save"`
	Check  string            `yaml:"check"`
}

type folder struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
	Steps       []step `yaml:"steps"`
}

// contract is an OpenAPI file.
type contract struct {
	name       string // of its schemas in the collection
	components object
	ops        []operation
}

type operation struct {
	id, method, path string
	doc              object
}

func generate(repo fs.FS) ([]byte, error) {
	api, err := load(repo, "api", "api/openapi.yaml")
	if err != nil {
		return nil, err
	}
	oidc, err := load(repo, "oidc", "api/oidc.yaml")
	if err != nil {
		return nil, err
	}
	oidc.ops = slices.DeleteFunc(oidc.ops, func(o operation) bool { return o.id != "token" })
	var folders []folder
	if err := readYAML(repo, dir+"scenario.yaml", &folders); err != nil {
		return nil, err
	}

	ops, answers := map[string]operation{}, object{}
	for _, c := range []contract{api, oidc} {
		for _, op := range c.ops {
			ops[op.id] = op
			if answers[op.id], err = c.answers(op); err != nil {
				return nil, fmt.Errorf("%s: %w", op.id, err)
			}
		}
	}
	variables := object{"access_token": "", "cookies": "{}"}
	items := []any{}
	for _, f := range folders {
		requests := []any{}
		for _, s := range f.Steps {
			item, err := s.item(repo, ops)
			if err != nil {
				return nil, fmt.Errorf("%s: %s: %w", f.Name, s.Name, err)
			}
			requests = append(requests, item)
		}
		items = append(items, object{"name": f.Name, "description": f.Description, "item": requests})
	}
	items = append(items, api.reference(variables))

	schemas := object{"api": api.schemas(), "oidc": oidc.schemas()}
	values := []any{}
	for name, value := range map[string]any{"contract_answers": answers, "contract_schemas": schemas} {
		b, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		variables[name] = string(b)
	}
	for _, name := range slices.Sorted(maps.Keys(variables)) {
		values = append(values, object{"key": name, "value": variables[name]})
	}
	check, err := script(repo, "contract.js")
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err = enc.Encode(object{
		"info": object{
			"name":        "Central IAM Management API",
			"schema":      "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
			"description": "Generated from api/openapi.yaml and api/postman/scenario.yaml by `make postman`. Do not edit it. How to run it: docs/11-operations.md §9.",
		},
		"auth":     bearer("access_token"),
		"event":    []any{event("test", check)},
		"variable": values,
		"item":     items,
	})
	return out.Bytes(), err
}

// item is the request of a step with its scripts.
func (s step) item(repo fs.FS, ops map[string]operation) (object, error) {
	method, url, ok := strings.Cut(s.Request, " ")
	headers := map[string]string{}
	if s.Op != "" {
		op, known := ops[s.Op]
		if !known || s.Request != "" {
			return nil, fmt.Errorf("no operation %q that works today, or a request next to it", s.Op)
		}
		method, url, ok = op.method, "{{baseUrl}}"+op.path, true
		for name, value := range s.Path {
			if !strings.Contains(url, "{"+name+"}") {
				return nil, fmt.Errorf("the path has no %s", name)
			}
			url = strings.ReplaceAll(url, "{"+name+"}", value)
		}
		if rest := strings.ReplaceAll(strings.ReplaceAll(url, "{{", ""), "}}", ""); strings.Contains(rest, "{") {
			return nil, fmt.Errorf("a parameter of %s has no value", url)
		}
		if method == "POST" && s.Op != "token" {
			headers["Idempotency-Key"] = "{{$guid}}"
		}
	}
	if !ok || s.Status == 0 {
		return nil, errors.New("needs op or request, and status")
	}
	request := object{"method": method}
	switch {
	case s.Body != nil:
		b, err := json.MarshalIndent(s.Body, "", "  ")
		if err != nil {
			return nil, err
		}
		request["body"] = rawJSON(string(b))
	case s.Form != nil:
		form := []any{}
		for _, k := range slices.Sorted(maps.Keys(s.Form)) {
			form = append(form, object{"key": k, "value": s.Form[k]})
		}
		request["body"] = object{"mode": "urlencoded", "urlencoded": form}
	}
	if s.Browser {
		headers["Cookie"] = "{{cookie_header}}"
		if method == "POST" {
			headers["Origin"] = "{{baseUrl}}" // which the IAM's forms ask for
		}
	}
	maps.Copy(headers, s.Headers)
	sent := []any{}
	for _, k := range slices.Sorted(maps.Keys(headers)) {
		if headers[k] != "" {
			sent = append(sent, object{"key": k, "value": headers[k]})
		}
	}
	request["header"], request["url"] = sent, urlOf(url, s.Query)
	switch {
	case s.Token != nil && *s.Token != "":
		request["auth"] = bearer(*s.Token)
	case s.Token != nil || s.Browser || !strings.Contains(url, "/api/v1/") || s.Op == "":
		request["auth"] = object{"type": "noauth"}
	}

	before := []string{setContract(s.Op)}
	for _, k := range slices.Sorted(maps.Keys(s.Set)) {
		before = append(before, fmt.Sprintf("pm.collectionVariables.set(%s, pm.variables.replaceIn(%s));", quote(k), quote(s.Set[k])))
	}
	if s.Before != "" {
		b, err := script(repo, s.Before)
		if err != nil {
			return nil, err
		}
		before = append(before, b)
	}
	after := []string{fmt.Sprintf("pm.test('status is %d', () => pm.response.to.have.status(%d));", s.Status, s.Status)}
	if s.Browser {
		cookies, err := script(repo, "browser-before.js")
		if err != nil {
			return nil, err
		}
		keep, err := script(repo, "browser-after.js")
		if err != nil {
			return nil, err
		}
		before, after = append(before, cookies), append(after, keep)
	}
	if s.Code != "" {
		after = append(after, fmt.Sprintf("pm.test('problem is %s', () => pm.expect(pm.response.json().type).to.match(/\\/errors\\/%s$/));", s.Code, s.Code))
	}
	for _, k := range slices.Sorted(maps.Keys(s.Save)) {
		after = append(after, fmt.Sprintf(`pm.test('answers %s', () => {
  const value = pm.response.json()[%s];
  pm.expect(value).to.be.a('string').and.not.empty;
  pm.collectionVariables.set(%s, value);
});`, s.Save[k], quote(s.Save[k]), quote(k)))
	}
	if s.Check != "" {
		after = append(after, strings.TrimSpace(s.Check))
	}
	item := object{"name": s.Name, "request": request,
		"event": []any{event("prerequest", strings.Join(before, "\n")), event("test", strings.Join(after, "\n"))}}
	if s.Browser {
		item["protocolProfileBehavior"] = object{"followRedirects": false}
	}
	return item, nil
}

// reference is a folder with every operation as an example, to try by hand.
// It adds the path parameters to variables.
func (c contract) reference(variables object) object {
	byTag, tags := map[string][]any{}, []string{}
	for _, op := range c.ops {
		if needsBrowser(op) {
			continue
		}
		url, tag := "{{baseUrl}}"+strings.NewReplacer("{", "{{", "}", "}}").Replace(op.path), op.doc["tags"].([]any)[0].(string)
		headers, query := []any{}, []any{}
		for _, p := range list(op.doc["parameters"]) {
			p := c.resolve(p)
			name := p["name"].(string)
			entry := object{"key": name, "value": "", "description": p["description"], "disabled": p["required"] != true}
			switch p["in"] {
			case "path":
				if _, ok := variables[name]; !ok {
					variables[name] = ""
				}
			case "query":
				query = append(query, entry)
			case "header":
				entry["value"] = map[string]string{"Idempotency-Key": "{{$guid}}", "If-Match": "{{etag}}"}[name]
				headers = append(headers, entry)
			}
		}
		request := object{"method": op.method, "description": op.doc["description"], "header": headers,
			"url": object{"raw": url, "host": []any{"{{baseUrl}}"}, "path": strings.Split(strings.TrimPrefix(url, "{{baseUrl}}/"), "/"), "query": query}}
		if b := c.exampleBody(op); b != nil {
			request["body"] = b
		} else if file := c.fileType(op); file != "" {
			request["body"] = object{"mode": "file", "file": object{"src": ""}}
			request["header"] = append(headers, object{"key": "Content-Type", "value": file})
		}
		if s, _ := op.doc["security"].([]any); len(s) == 0 {
			request["auth"] = object{"type": "noauth"}
		}
		if byTag[tag] == nil {
			tags = append(tags, tag)
		}
		byTag[tag] = append(byTag[tag], object{"name": op.doc["summary"], "request": request,
			"event": []any{event("prerequest", setContract(op.id))}})
	}
	folders := []any{}
	for _, tag := range tags {
		folders = append(folders, object{"name": tag, "item": byTag[tag]})
	}
	return object{"name": "Reference", "item": folders,
		"description": "Every operation that works today with an access token, with the example of the contract. Set the variables of the path (`mem`, `cli`, ...) and get a token with the first request of the scenario. The answers are checked against the contract here too."}
}

// fileType is the first content type of an operation that takes a file.
func (c contract) fileType(op operation) string {
	content, _ := c.resolve(op.doc["requestBody"])["content"].(object)
	for _, name := range slices.Sorted(maps.Keys(content)) {
		if name != "application/json" {
			return name
		}
	}
	return ""
}

// needsBrowser: only a page of the IAM can call it, with the cookies of a
// signed-in person and the CSRF token in that page.
func needsBrowser(op operation) bool {
	schemes := list(op.doc["security"])
	return len(schemes) > 0 && !slices.ContainsFunc(schemes, func(s any) bool { return s.(object)["managementToken"] != nil })
}

func (c contract) exampleBody(op operation) object {
	content, _ := c.resolve(op.doc["requestBody"])["content"].(object)
	media, ok := content["application/json"].(object)
	if !ok {
		return nil
	}
	example := media["example"]
	examples, _ := media["examples"].(object)
	for _, name := range slices.Sorted(maps.Keys(examples)) {
		if example == nil {
			example = c.resolve(examples[name])["value"]
		}
	}
	b, err := json.MarshalIndent(example, "", "  ")
	if err != nil || example == nil {
		return nil
	}
	return rawJSON(string(b))
}

// answers lists, by status, the schema of each content type and the headers
// that the contract promises.
func (c contract) answers(op operation) (object, error) {
	out := object{}
	for status, r := range op.doc["responses"].(object) {
		res := c.resolve(r)
		if res == nil {
			return nil, fmt.Errorf("response %s cannot be read", status)
		}
		content := object{}
		media, _ := res["content"].(object)
		for typ, m := range media {
			schema, _ := m.(object)["schema"].(object)
			if typ != "application/json" && typ != "application/problem+json" {
				schema = object{} // not JSON
			}
			content[typ] = draft7(schema)
		}
		headers, _ := res["headers"].(object)
		out[status] = object{"content": content, "headers": slices.AppendSeq([]string{}, maps.Keys(headers))}
		slices.Sort(out[status].(object)["headers"].([]string))
	}
	return object{"schemas": c.name, "statuses": out}, nil
}

// schemas are the contract's schemas as `$defs` of draft 7, which is what
// the validator in Postman's sandbox (Ajv 6) knows.
func (c contract) schemas() object { return draft7(c.components["schemas"]).(object) }

// draft7 converts a schema of OpenAPI 3.1. In draft 7 a $ref hides what
// stands next to it, so that moves into an allOf.
func draft7(v any) any {
	switch v := v.(type) {
	case []any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = draft7(v[i])
		}
		return out
	case object:
		out := object{}
		for k, val := range v {
			// Notes and formats that say nothing about JSON are left out.
			if k == "description" && isText(val) || k == "example" || k == "examples" && !isObject(val) || strings.HasPrefix(k, "x-") || k == "format" && (val == "password" || val == "binary") {
				continue
			}
			out[k] = draft7(val)
		}
		if ref, ok := out["$ref"].(string); ok {
			out["$ref"] = strings.Replace(ref, "#/components/schemas/", "#/$defs/", 1)
			if len(out) > 1 {
				all := []any{object{"$ref": out["$ref"]}}
				delete(out, "$ref")
				more, _ := out["allOf"].([]any)
				out["allOf"] = append(all, more...)
			}
		}
		return out
	default:
		return v
	}
}

func isText(v any) bool   { _, ok := v.(string); return ok }
func isObject(v any) bool { _, ok := v.(object); return ok }

// load reads the operations of an OpenAPI file that work today, in its order.
func load(repo fs.FS, name, file string) (contract, error) {
	var root yaml.Node
	var doc object
	if err := errors.Join(readYAML(repo, file, &root), readYAML(repo, file, &doc)); err != nil {
		return contract{}, err
	}
	c := contract{name: name, components: doc["components"].(object)}
	paths := doc["paths"].(object)
	for _, p := range keys(child(root.Content[0], "paths")) {
		item := paths[p].(object)
		for _, m := range []string{"get", "post", "put", "patch", "delete"} {
			if op, ok := item[m].(object); ok && op["x-status"] == "implemented" {
				c.ops = append(c.ops, operation{id: op["operationId"].(string), method: strings.ToUpper(m), path: p, doc: op})
			}
		}
	}
	if len(c.ops) == 0 {
		return c, fmt.Errorf("%s documents no operation", file)
	}
	return c, nil
}

func child(n *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return &yaml.Node{}
}

func keys(n *yaml.Node) (out []string) {
	for i := 0; i+1 < len(n.Content); i += 2 {
		out = append(out, n.Content[i].Value)
	}
	return out
}

// resolve follows a reference to a component.
func (c contract) resolve(v any) object {
	o, _ := v.(object)
	ref, ok := o["$ref"].(string)
	if !ok {
		return o
	}
	kind, name := path.Split(strings.TrimPrefix(ref, "#/components/"))
	group, _ := c.components[strings.TrimSuffix(kind, "/")].(object)
	return c.resolve(group[name])
}

func list(v any) []any { l, _ := v.([]any); return l }

func readYAML(repo fs.FS, file string, into any) error {
	b, err := fs.ReadFile(repo, file)
	if err != nil {
		return err
	}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(into); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	return nil
}

func script(repo fs.FS, name string) (string, error) {
	b, err := fs.ReadFile(repo, dir+"scripts/"+name)
	return strings.TrimSpace(string(b)), err
}

func setContract(op string) string {
	return fmt.Sprintf("pm.variables.set('contract', %s);", quote(op))
}

func quote(s string) string { return strconv.Quote(s) }

func event(listen, code string) object {
	return object{"listen": listen, "script": object{"type": "text/javascript", "exec": strings.Split(code, "\n")}}
}

func bearer(variable string) object {
	return object{"type": "bearer", "bearer": []any{object{"key": "token", "value": "{{" + variable + "}}", "type": "string"}}}
}

func rawJSON(body string) object {
	return object{"mode": "raw", "raw": body, "options": object{"raw": object{"language": "json"}}}
}

// urlOf is a URL that starts with a variable.
func urlOf(raw string, query map[string]string) object {
	host, rest, _ := strings.Cut(raw, "/")
	params, pairs := []any{}, []string{}
	for _, k := range slices.Sorted(maps.Keys(query)) {
		params = append(params, object{"key": k, "value": query[k]})
		pairs = append(pairs, k+"="+query[k])
	}
	out := object{"raw": raw, "host": []any{host}}
	if rest != "" {
		out["path"] = strings.Split(rest, "/")
	}
	if len(params) > 0 {
		out["raw"], out["query"] = raw+"?"+strings.Join(pairs, "&"), params
	}
	return out
}
