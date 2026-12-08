package main

import (
	"fmt"

	_ "github.com/lib/pq"
	"github.com/unused/thing"
	"golang.org/x/net/html"
	yaml "gopkg.in/yaml.v3"
)

var _ = thing.Version

func main() {
	doc, _ := html.Parse(nil)
	var v any
	_ = yaml.Unmarshal(nil, &v)
	fmt.Println(doc)
}
