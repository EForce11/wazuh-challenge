package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
)

const (
	quarantineDir = `C:\Quarantine`
	logFilePath   = `C:\Program Files (x86)\ossec-agent\active-response\active-responses.log`
)

// Struct yapısını gönderdiğin JSON'daki "image" ve "processId" alanlarına göre güncelledik.
type WazuhAlert struct {
	Parameters struct {
		Alert struct {
			Data struct {
				Win struct {
					EventData struct {
						Image     string `json:"image"`
						ProcessId string `json:"processId"`
					} `json:"eventdata"`
				} `json:"win"`
			} `json:"data"`
		} `json:"alert"`
	} `json:"parameters"`
}

func main() {

	logFile, err := os.OpenFile(
		logFilePath,
		os.O_APPEND|os.O_CREATE|os.O_WRONLY,
		0644,
	)

	if err != nil {
		return
	}

	defer logFile.Close()

	logger := log.New(logFile, "[quarantine-response] ", log.LstdFlags)

	rawInput, err := io.ReadAll(os.Stdin)
	if err != nil {
		logger.Printf("Failed reading stdin: %v", err)
		return
	}

	var alert WazuhAlert

	if err := json.Unmarshal(rawInput, &alert); err != nil {
		logger.Printf("JSON parse error: %v", err)
		return
	}

	// Logdan gelen verileri değişkenlere atıyoruz
	targetImage := alert.Parameters.Alert.Data.Win.EventData.Image
	processId := alert.Parameters.Alert.Data.Win.EventData.ProcessId

	if targetImage == "" {
		logger.Println("No image path found in alert")
		return
	}

	fileName := filepath.Base(targetImage)

	// --- 1. AŞAMA: PROCESS KILL (Artık PID ile nokta atışı) ---
	if processId != "" {
		logger.Printf("Attempting to kill process PID: %s (%s)", processId, fileName)
		
		// taskkill komutunu /IM (Image Name) yerine /PID (Process ID) ile çalıştırıyoruz.
		killCmd := exec.Command("taskkill", "/F", "/T", "/PID", processId)
		err = killCmd.Run()
		if err != nil {
			logger.Printf("Process PID %s could not be killed (maybe already dead): %v", processId, err)
		} else {
			logger.Printf("Successfully killed active process PID: %s", processId)
		}
	} else {
		logger.Printf("No ProcessId found, skipping kill phase.")
	}

	// --- 2. AŞAMA: KARANTİNA ---
	// Dosyanın hala orada olup olmadığını kontrol ediyoruz
	if _, err := os.Stat(targetImage); err != nil {
		logger.Printf("File does not exist or already removed: %s", targetImage)
		return
	}

	if err := os.MkdirAll(quarantineDir, 0755); err != nil {
		logger.Printf("Failed creating quarantine dir: %v", err)
		return
	}

	dest := filepath.Join(quarantineDir, fileName)

	// Dosyayı karantinaya taşıyoruz
	err = os.Rename(targetImage, dest)
	if err != nil {
		logger.Printf("Failed moving file (might still be locked by AV/OS): %v", err)
		return
	}

	logger.Printf("File quarantined successfully: %s -> %s", targetImage, dest)

	fmt.Println("Threat neutralized and file quarantined")
}
