module example.com/app

go 1.21.0

require (
	github.com/gin-gonic/gin v1.9.0
	golang.org/x/net v0.7.0 // indirect
	example.com/local v0.0.0
)

require github.com/go-playground/validator/v10 v10.11.2 // indirect

replace example.com/local => ../local
