package auth

import (
	"fmt"
	"os"
	"strings"

	"github.com/TheTractorHacker/dunree/mod/database"
	"github.com/TheTractorHacker/dunree/mod/database/dbinc"
)

// ResetTwoFactor is the offline recovery of a locked out owner (-reset_2fa=<user>): it switches two-step
// sign-in off for one account and ends its sessions. The password stays. Dunree must be stopped.
func ResetTwoFactor(databaseBackend *string, databasePath *string, username string) error {
	if _, err := os.Stat(*databasePath); err != nil {
		return fmt.Errorf("no database at %s. Run this in the folder Dunree runs in, or add -dbpath=/path/to/sys.db", *databasePath)
	}
	db, err := database.NewDatabase(*databasePath, backendTypeFor(*databaseBackend))
	if err != nil {
		return fmt.Errorf("unable to open the database, stop Dunree first: %w", err)
	}
	defer db.Close()
	if !db.TableExists("auth") {
		return fmt.Errorf("%s holds no accounts", *databasePath)
	}
	db.NewTable("auth")
	if !db.KeyExists("auth", "passhash/"+username) {
		a := AuthAgent{Database: db}
		return fmt.Errorf("there is no account %q. Accounts: %s", username, strings.Join(a.ListUsers(), ", "))
	}
	if !db.KeyExists("auth", twoFactorPrefix+username) {
		return fmt.Errorf("two-step sign-in is not on for %q, nothing to do", username)
	}
	var ver int
	db.Read("auth", "sessver/"+username, &ver)
	if err := db.Write("auth", "sessver/"+username, ver+1); err != nil {
		return err
	}
	return db.Delete("auth", twoFactorPrefix+username)
}

func backendTypeFor(name string) dbinc.BackendType {
	switch name {
	case "leveldb":
		return dbinc.BackendLevelDB
	case "boltdb":
		return dbinc.BackendBoltDB
	case "fsdb":
		return dbinc.BackendFSOnly
	}
	return database.GetRecommendedBackendType()
}

/* Handle account reset by removing all users from the system */
func ResetAccount(databaseBackend *string, databasePath *string) {
	fmt.Println("Resetting admin account...")

	//Initialize the database to access the auth table
	backendType := database.GetRecommendedBackendType()
	if *databaseBackend != "auto" {
		switch *databaseBackend {
		case "leveldb":
			backendType = 2
		case "boltdb":
			backendType = 0
		case "fsdb":
			backendType = 1
		default:
			fmt.Println("Unknown database backend: " + *databaseBackend)
			fmt.Println("Using auto detected backend")
		}
	}

	db, err := database.NewDatabase(*databasePath, backendType)
	if err != nil {
		fmt.Println("Error opening database:", err)
		return
	}
	defer db.Close()

	//Check if auth table exists
	if !db.TableExists("auth") {
		fmt.Println("No auth table found. Nothing to reset.")
		return
	}

	//Drop the auth table to remove all users
	err = db.DropTable("auth")
	if err != nil {
		fmt.Println("Error dropping auth table:", err)
		return
	}

	fmt.Println("Successfully reset admin account. All users have been removed from the system.")
	fmt.Println("Please restart and create a new admin account.")
}
