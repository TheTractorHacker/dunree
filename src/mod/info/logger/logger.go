package logger

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
)

/*
	Dunree Logger

	This script is designed to make a managed log for the Dunree
	and replace the ton of log.Println in the system core.
	The core logger is based in golang's build-in log package
*/

type Logger struct {
	Prefix         string        //Prefix for log files
	LogFolder      string        //Folder to store the log  file
	CurrentLogFile string        //Current writing filename
	RotateOption   *RotateOption //Options for log rotation, see rotate.go
	Sites          *SiteLogs     `json:"-"` //Optional per-site request logs, see sitelog.go (nil = global log only)

	//ECHField, when set, returns the ECH result of a request for the request log ("accepted outer=name"), or ""
	//for no field. Optional and off by default: without it the line format is unchanged. See trafficlog.go.
	ECHField func(r *http.Request) string `json:"-"`

	//Internal
	logRotateTicker *time.Ticker
	logger          *log.Logger
	file            *os.File
}

// Create a new logger that log to files
func NewLogger(logFilePrefix string, logFolder string) (*Logger, error) {
	err := os.MkdirAll(logFolder, 0750)
	if err != nil {
		return nil, err
	}

	thisLogger := Logger{
		Prefix:    logFilePrefix,
		LogFolder: logFolder,
	}

	//Create the log file if not exists
	logFilePath := thisLogger.getLogFilepath()
	f, err := os.OpenFile(logFilePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640)
	if err != nil {
		return nil, err
	}
	thisLogger.CurrentLogFile = logFilePath
	thisLogger.file = f

	//Initiate the log rotation ticker
	thisLogger.logRotateTicker = time.NewTicker(5 * time.Minute)
	go func() {
		for range thisLogger.logRotateTicker.C {
			err := thisLogger.RotateLog()
			if err != nil {
				log.Println("Log rotation error: ", err.Error())
			}
		}
	}()

	//Start the logger
	logger := log.New(f, "", log.Flags()&^(log.Ldate|log.Ltime))
	logger.SetFlags(0)
	logger.SetOutput(f)
	thisLogger.logger = logger
	return &thisLogger, nil
}

// Create a fmt logger that only log to STDOUT
func NewFmtLogger() (*Logger, error) {
	return &Logger{
		Prefix:         "",
		LogFolder:      "",
		CurrentLogFile: "",
		logger:         nil,
		file:           nil,
	}, nil
}

// SetRotateOption will set the log rotation option
func (l *Logger) SetRotateOption(option *RotateOption) {
	l.RotateOption = option
}

func (l *Logger) getLogFilepath() string {
	year, month, _ := time.Now().Date()
	return filepath.Join(l.LogFolder, l.Prefix+"_"+strconv.Itoa(year)+"-"+strconv.Itoa(int(month))+".log")
}

// PrintAndLog will log the message to file and print the log to STDOUT
func (l *Logger) PrintAndLog(title string, message string, originalError error) {
	go func() {
		l.Log(title, message, originalError, true)
	}()
}

// Println is a fast snap-in replacement for log.Println
func (l *Logger) Println(v ...interface{}) {
	//Convert the array of interfaces into string
	message := fmt.Sprint(v...)
	go func() {
		l.Log("internal", string(message), nil, true)
	}()
}

func (l *Logger) Log(title string, errorMessage string, originalError error, copyToSTDOUT bool) {
	//Much of what is logged comes from visitors: a line break or terminal code in it must not start a
	//line of its own (a forged entry) or rewrite the screen of whoever reads the log
	title, errorMessage = logLine(title), logLine(errorMessage)
	if originalError != nil {
		originalError = errors.New(logLine(originalError.Error()))
	}
	l.ValidateAndUpdateLogFilepath()
	if l.logger == nil || copyToSTDOUT {
		//Use STDOUT instead of logger
		if originalError == nil {
			fmt.Println("[" + time.Now().Format("2006-01-02 15:04:05.000000") + "] [" + title + "] [system:info] " + errorMessage)
		} else {
			fmt.Println("[" + time.Now().Format("2006-01-02 15:04:05.000000") + "] [" + title + "] [system:error] " + errorMessage + ": " + originalError.Error())
		}
	}

	if l.logger != nil {
		if originalError == nil {
			l.logger.Println("[" + time.Now().Format("2006-01-02 15:04:05.000000") + "] [" + title + "] [system:info] " + errorMessage)
		} else {
			l.logger.Println("[" + time.Now().Format("2006-01-02 15:04:05.000000") + "] [" + title + "] [system:error] " + errorMessage + ": " + originalError.Error())
		}
	}

}

// LogRaw writes one pre-formatted line (e.g. a JSON audit record) to the log
// file without adding any prefix, timestamp or STDOUT copy.
func (l *Logger) LogRaw(line string) {
	l.ValidateAndUpdateLogFilepath()
	if l.logger != nil {
		l.logger.Println(line)
	}
}

// Validate if the logging target is still valid (detect any months change)
func (l *Logger) ValidateAndUpdateLogFilepath() {
	if l.file == nil {
		return
	}
	expectedCurrentLogFilepath := l.getLogFilepath()
	if l.CurrentLogFile != expectedCurrentLogFilepath {
		//Change of month. Update to a new log file
		l.file.Close()
		l.file = nil

		//Archive the old log file
		err := l.ArchiveLog(l.CurrentLogFile)
		if err != nil {
			log.Println("Unable to archive old log file: ", err.Error())
		}

		//Create a new log file
		f, err := os.OpenFile(expectedCurrentLogFilepath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640)
		if err != nil {
			log.Println("Unable to create new log. Logging is disabled: ", err.Error())
			l.logger = nil
			return
		}
		l.CurrentLogFile = expectedCurrentLogFilepath
		l.file = f

		//Start a new logger
		logger := log.New(f, "", log.Default().Flags())
		l.logger = logger
	}
}

func (l *Logger) Close() {
	if l.file != nil {
		if err := l.file.Close(); err != nil {
			log.Println("Error closing log file:", err)
		}
	}
	l.StopLogRotateTicker()
}

// logLine writes line breaks as \n and \r and replaces other control characters (tabs stay)
func logLine(s string) string {
	if strings.IndexFunc(s, isLineControl) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range strings.TrimRight(s, "\r\n") {
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case isLineControl(r):
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isLineControl(r rune) bool {
	return r != '\t' && (unicode.IsControl(r) || r == '\u2028' || r == '\u2029')
}
