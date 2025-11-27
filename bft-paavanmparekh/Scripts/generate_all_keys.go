package main

import (
	"fmt"
	"os"

	"github.com/F25-CSE535/bft-paavanmparekh/Configurations"
)

func main() {
	dir := "../Configurations/keys"
	if err := Configurations.GenerateAndSaveKeys(dir); err != nil {
		fmt.Printf("Failed to generate keys: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("Successfully generated all node and client keys")
}
