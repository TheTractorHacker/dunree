package streamproxy

/*
	Game server presets

	A preset knows the ports a game server needs, so the owner does not have to look them up. A preset with
	several ports creates one rule per port (a rule has a single listening port); a game that needs the same port on
	TCP and on UDP is one rule with both switched on.
*/

// GamePort is one port a game server uses
type GamePort struct {
	Port int
	TCP  bool
	UDP  bool
	Note string // what this port is used for, plain words
}

// GamePreset describes a game for the "Add a game server" flow
type GamePreset struct {
	ID          string
	Name        string
	Blurb       string // one plain sentence
	Ports       []GamePort
	IdleSeconds int    // suggested idle timeout (seconds); the UDP session / retry timeout of the rule
	McStatus    bool   // the game can show players online (Minecraft Java status ping)
	Hint        string // what the players type; {port} is replaced with the first listening port
	Generic     bool   // a generic preset: the owner types the port
}

// GamePresets is the list shown in the UI, in display order
var GamePresets = []GamePreset{
	{ID: "minecraft-java", Name: "Minecraft: Java Edition", Blurb: "The classic PC game. Players join with a server address.",
		Ports: []GamePort{{Port: 25565, TCP: true, Note: "game"}}, IdleSeconds: 10, McStatus: true,
		Hint: "Players add this server in Minecraft as <this server's address>:{port}."},
	{ID: "minecraft-bedrock", Name: "Minecraft: Bedrock Edition", Blurb: "Phones, consoles and Windows 10/11. Uses UDP.",
		Ports: []GamePort{{Port: 19132, UDP: true, Note: "game"}}, IdleSeconds: 120,
		Hint: "Players add this server in Minecraft with this server's address and port {port}."},
	{ID: "valheim", Name: "Valheim", Blurb: "Needs three UDP ports; one rule is created for each.",
		Ports: []GamePort{{Port: 2456, UDP: true, Note: "game"}, {Port: 2457, UDP: true, Note: "server list"}, {Port: 2458, UDP: true, Note: "reserved"}}, IdleSeconds: 120,
		Hint: "Players join with this server's address and port {port}."},
	{ID: "terraria", Name: "Terraria", Blurb: "A TCP game server.",
		Ports: []GamePort{{Port: 7777, TCP: true, Note: "game"}}, IdleSeconds: 10,
		Hint: "Players join with this server's address and port {port}."},
	{ID: "rust", Name: "Rust", Blurb: "The game port only. Do not forward the remote console (RCON) port.",
		Ports: []GamePort{{Port: 28015, UDP: true, Note: "game"}}, IdleSeconds: 120,
		Hint: "Players join with this server's address and port {port}."},
	{ID: "cs2", Name: "Counter-Strike 2 and other Source games", Blurb: "Uses port 27015 on both TCP and UDP; one rule covers both.",
		Ports: []GamePort{{Port: 27015, TCP: true, UDP: true, Note: "game and server list"}}, IdleSeconds: 120,
		Hint: "Players join with this server's address and port {port}."},
	{ID: "factorio", Name: "Factorio", Blurb: "A UDP game server.",
		Ports: []GamePort{{Port: 34197, UDP: true, Note: "game"}}, IdleSeconds: 120,
		Hint: "Players join with this server's address and port {port}."},
	{ID: "generic-tcp", Name: "Another game or service (TCP)", Blurb: "You type the port.", Generic: true,
		Ports: []GamePort{{TCP: true}}, IdleSeconds: 10, Hint: "Players use this server's address and port {port}."},
	{ID: "generic-udp", Name: "Another game or service (UDP)", Blurb: "You type the port.", Generic: true,
		Ports: []GamePort{{UDP: true}}, IdleSeconds: 120, Hint: "Players use this server's address and port {port}."},
	{ID: "generic-both", Name: "Another game or service (TCP and UDP)", Blurb: "You type the port; it is used on both.", Generic: true,
		Ports: []GamePort{{TCP: true, UDP: true}}, IdleSeconds: 120, Hint: "Players use this server's address and port {port}."},
}

// FindGamePreset returns the preset with the given ID
func FindGamePreset(id string) (GamePreset, bool) {
	for _, p := range GamePresets {
		if p.ID == id {
			return p, true
		}
	}
	return GamePreset{}, false
}
