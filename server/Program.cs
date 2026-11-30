// SERVER - Telemetria sicura (HttpListener + JSON Schema da file)
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Json.Schema;

class Server
{
    // Parametri pubblici del gruppo Diffie-Hellman usato per concordare una chiave.
    // Gruppo 14 di RFC 3526 (2048 bit), g = 2
    static BigInteger P = Hex(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
        "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
        "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05" +
        "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB" +
        "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718" +
        "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF");
    static BigInteger G = 2;

    // session_id -> chiave di sessione
    static ConcurrentDictionary<string, byte[]> sessioni = new();
    // Misure ricevute durante questa esecuzione, conservate come stringhe JSON.
    static List<string> misure = new();

    // Schemi JSON caricati all'avvio e riutilizzati per validare le richieste.
    static JsonSchema schHandshake = Carica("handshake_request.json");
    static JsonSchema schTelemetry = Carica("telemetry.json");
    static JsonSchema schReadings = Carica("readings_request.json");

    static void Main()
    {
        // Crea il server HTTP e lo limita alle connessioni provenienti da questa macchina.
        HttpListener listener = new HttpListener();
        listener.Prefixes.Add("http://127.0.0.1:11111/");
        listener.Start();

        // Accetta una richiesta alla volta e continua finche' il processo e' in esecuzione.
        while (true)
        {
            Console.WriteLine("Waiting connection ... ");
            HttpListenerContext ctx = listener.GetContext();
            try
            {
                Handle(ctx);
            }
            catch (Exception ex)
            {
                // Registra l'errore e prova a notificare al client un errore interno HTTP 500.
                Console.WriteLine(ex.Message);
                try { Send(ctx, 500, Err("errore interno")); } catch { }
            }
        }
    }

    // ---------- Smistamento ----------
    static void Handle(HttpListenerContext ctx)
    {
        // Ricava il percorso richiesto, ad esempio "/api/telemetry".
        string path = ctx.Request.Url!.AbsolutePath;

        // Accetta solo gli endpoint implementati da questo server.
        string[] endpoints = { "/api/handshake", "/api/telemetry", "/api/readings", "/api/close" };
        if (!endpoints.Contains(path))
        {
            Send(ctx, 404, Err("endpoint inesistente"));
            return;
        }
        if (ctx.Request.HttpMethod != "POST")
        {
            Send(ctx, 501, Err("metodo non implementato"));
            return;
        }
        // Legge il corpo della richiesta e prova a interpretarlo come JSON.
        // Il ? indica che body può essere null, ad esempio se il JSON non è valido.
        JsonNode? body;
        try
        {
            // Apre il flusso contenente il corpo della richiesta.
            using StreamReader reader = new StreamReader(ctx.Request.InputStream, Encoding.UTF8);
            // Legge il testo e lo converte in un nodo JSON.
            body = JsonNode.Parse(reader.ReadToEnd());
        }
        // Se la lettura o il parsing falliscono, considera il corpo non valido.
        catch { body = null; }
        // Controlla che il corpo contenga effettivamente un JSON valido.
        if (body == null)
        {
            // Risponde con errore HTTP 400 e interrompe la gestione della richiesta.
            Send(ctx, 400, Err("JSON non valido"));
            return;
        }

        // Inoltra il JSON al gestore corrispondente all'endpoint chiamato.
        if (path == "/api/handshake") Handshake(ctx, body);
        else if (path == "/api/telemetry") Telemetry(ctx, body);
        else if (path == "/api/readings") Readings(ctx, body);
        else Close(ctx, body);
    }

    // ---------- /api/handshake (in chiaro, validato con lo schema) ----------
    static void Handshake(HttpListenerContext ctx, JsonNode body)
    {
        // Controlla che il JSON contenga i campi e i valori previsti dallo schema.
        string? problema = Valida(schHandshake, body);
        if (problema != null) { Send(ctx, 400, Err(problema)); return; }

        // Legge i parametri Diffie-Hellman inviati dal client, espressi in esadecimale.
        BigInteger p = Hex((string)body["p"]!);
        BigInteger g = Hex((string)body["g"]!);
        BigInteger A = Hex((string)body["A"]!);

        // Impedisce di usare parametri diversi da quelli configurati dal server.
        if (p != P || g != G) { Send(ctx, 400, Err("gruppo DH non supportato")); return; }
        // Verifica che la chiave pubblica del client sia nell'intervallo ammesso.
        if (A <= 1 || A >= P - 1) { Send(ctx, 400, Err("chiave pubblica non valida")); return; }

        // Genera il segreto del server e calcola la sua chiave pubblica B e il segreto condiviso K.
        BigInteger b = new BigInteger(RandomNumberGenerator.GetBytes(32), isUnsigned: true);
        BigInteger B = BigInteger.ModPow(G, b, P);   // B = g^b mod p
        BigInteger K = BigInteger.ModPow(A, b, P);   // K = A^b mod p

        // Deriva la chiave AES di 32 byte facendo l'hash SHA-256 del segreto condiviso.
        byte[] chiave = SHA256.HashData(K.ToByteArray(isUnsigned: true, isBigEndian: true));
        // Crea un identificativo casuale e associa ad esso la chiave per le richieste successive.
        string sid = Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLower();
        sessioni[sid] = chiave;
        Console.WriteLine("Nuova sessione " + sid);

        // Invia al client l'identificativo e la chiave pubblica del server (questa risposta e' in chiaro).
        Send(ctx, 200, new JsonObject { ["session_id"] = sid, ["B"] = B.ToString("X") }.ToJsonString());
    }

    // ---------- /api/telemetry ----------
    static void Telemetry(HttpListenerContext ctx, JsonNode busta)
    {
        // Prima verifica la sessione e decifra la busta; in caso di errore Apri invia la risposta.
        if (!Apri(ctx, busta, out string sid, out byte[] chiave, out JsonNode? msg)) return;

        // Valida il messaggio decifrato prima di usarne i campi.
        string? problema = Valida(schTelemetry, msg!);
        if (problema != null)
        {
            Reply(ctx, 400, sid, chiave, new JsonObject { ["error"] = problema });
            return;
        }

        // Protegge la lista dagli accessi simultanei e aggiunge la misura anche al file su disco.
        lock (misure)
        {
            misure.Add(msg!.ToJsonString());
            File.AppendAllText("readings.json", msg.ToJsonString() + "\n");
        }

        // Seleziona l'intervallo di temperatura ammesso in base al tipo di carico.
        string tipo = (string)msg["cargo_type"]!;
        double t = (double)msg["temperature_c"]!;
        (double min, double max) = tipo switch
        {
            "pharma" => (2.0, 8.0),
            "food" => (0.0, 6.0),
            _ => (-25.0, -15.0)   // frozen
        };
        bool allarme = t < min || t > max;

        // Prepara l'esito e aggiunge una spiegazione se la temperatura e' fuori intervallo.
        JsonObject ack = new JsonObject { ["status"] = "ok", ["alarm"] = allarme };
        if (allarme) ack["message"] = $"temperatura {t} fuori dall'intervallo {min}..{max} per {tipo}";
        Reply(ctx, 200, sid, chiave, ack);
    }

    // ---------- /api/readings ----------
    static void Readings(HttpListenerContext ctx, JsonNode busta)
    {
        // Verifica la sessione e decifra i criteri di ricerca ricevuti.
        if (!Apri(ctx, busta, out string sid, out byte[] chiave, out JsonNode? msg)) return;

        // Controlla che i criteri rispettino lo schema previsto.
        string? problema = Valida(schReadings, msg!);
        if (problema != null)
        {
            Reply(ctx, 400, sid, chiave, new JsonObject { ["error"] = problema });
            return;
        }

        // Legge il sensore e i limiti temporali opzionali della ricerca.
        string sensore = (string)msg!["sensor_id"]!;
        DateTimeOffset? da = msg["from"] != null ? DateTimeOffset.Parse((string)msg["from"]!) : null;
        DateTimeOffset? a = msg["to"] != null ? DateTimeOffset.Parse((string)msg["to"]!) : null;

        JsonArray risultato = new JsonArray();
        // Filtra le misure: devono appartenere al sensore e rientrare nell'intervallo richiesto.
        lock (misure)
        {
            foreach (string s in misure)
            {
                JsonNode m = JsonNode.Parse(s)!;
                if ((string)m["sensor_id"]! != sensore) continue;
                DateTimeOffset ts = DateTimeOffset.Parse((string)m["timestamp"]!);
                if (da != null && ts < da) continue; // Esclude le misure precedenti a "from".
                if (a != null && ts > a) continue;   // Esclude le misure successive a "to".
                risultato.Add(m);
            }
        }
        // Restituisce il numero di risultati e le misure trovate, cifrando la risposta.
        Reply(ctx, 200, sid, chiave, new JsonObject { ["count"] = risultato.Count, ["readings"] = risultato });
    }

    // ---------- /api/close ----------
    static void Close(HttpListenerContext ctx, JsonNode busta)
    {
        // Richiede una busta valida prima di chiudere la sessione.
        if (!Apri(ctx, busta, out string sid, out byte[] chiave, out JsonNode? msg)) return;
        // Invia la conferma prima di rimuovere la chiave, che serve per cifrare la risposta.
        Reply(ctx, 200, sid, chiave, new JsonObject { ["status"] = "closed" });
        sessioni.TryRemove(sid, out _);   // cancella la chiave
        Console.WriteLine("Sessione chiusa " + sid);
    }

    // ---------- Controlla la sessione e decifra la busta ----------
    static bool Apri(HttpListenerContext ctx, JsonNode busta, out string sid, out byte[] chiave, out JsonNode? msg)
    {
        // Imposta valori iniziali per i risultati restituiti tramite i parametri "out".
        sid = "";
        chiave = Array.Empty<byte>();
        msg = null;
        try
        {
            // Recupera l'identificativo della sessione dalla busta.
            sid = (string?)busta["session_id"] ?? "";
            if (sid == "") { Send(ctx, 401, Err("session_id mancante")); return false; }
            // La chiave AES viene cercata solo tra le sessioni create con l'handshake.
            if (!sessioni.TryGetValue(sid, out byte[]? k)) { Send(ctx, 404, Err("sessione inesistente")); return false; }
            chiave = k;

            // Decodifica da Base64 i dati cifrati e il tag di autenticazione.
            byte[] dati = Convert.FromBase64String((string)busta["ciphertext"]!);
            byte[] tag = Convert.FromBase64String((string)busta["tag"]!);
            // Il formato concordato mette il nonce nei primi 12 byte del campo ciphertext.
            byte[] nonce = dati[..12];
            byte[] cifrato = dati[12..];
            byte[] chiaro = new byte[cifrato.Length];

            // Decifra e verifica il tag: se i dati sono stati alterati, AES-GCM genera un'eccezione.
            using AesGcm aes = new AesGcm(chiave, 16);
            aes.Decrypt(nonce, cifrato, tag, chiaro);

            // Interpreta i byte decifrati come testo UTF-8 e poi come JSON.
            msg = JsonNode.Parse(Encoding.UTF8.GetString(chiaro));
            if (msg == null) throw new Exception();
            // Segnala al chiamante che la busta e' stata verificata e decifrata.
            return true;
        }
        catch
        {
            // Qualsiasi errore di formato, decifratura o autenticazione rende la busta non valida.
            Send(ctx, 400, Err("busta non valida o manomessa"));
            return false;
        }
    }

    // ---------- Validazione con lo schema (null = valido) ----------
    static string? Valida(JsonSchema schema, JsonNode nodo)
    {
        // Converte il nodo in un formato analizzabile dal validatore dello schema.
        JsonElement elemento = JsonDocument.Parse(nodo.ToJsonString()).RootElement;
        // Valida anche i formati dichiarati nello schema (per esempio data e ora).
        EvaluationResults r = schema.Evaluate(elemento, new EvaluationOptions
        {
            OutputFormat = OutputFormat.List,
            RequireFormatValidation = true
        });
        // Restituisce null se valido, altrimenti i dettagli degli errori in JSON.
        return r.IsValid ? null : JsonSerializer.Serialize(r);
    }

    static JsonSchema Carica(string nome)
    {
        // Cerca lo schema nella cartella "schemas" accanto ai file eseguibili dell'applicazione.
        return JsonSchema.FromFile(Path.Combine(AppContext.BaseDirectory, "schemas", nome));
    }

    // ---------- Risposte ----------
    static string Err(string testo)
    {
        // Confeziona un messaggio di errore nel formato JSON usato dalle risposte.
        return new JsonObject { ["error"] = testo }.ToJsonString();
    }

    static void Send(HttpListenerContext ctx, int code, string json)
    {
        // Prepara il corpo HTTP in UTF-8 e imposta stato, tipo e dimensione della risposta.
        byte[] bytes = Encoding.UTF8.GetBytes(json);
        ctx.Response.StatusCode = code;
        ctx.Response.ContentType = "application/json";
        ctx.Response.ContentLength64 = bytes.Length;
        ctx.Response.OutputStream.Write(bytes, 0, bytes.Length);
        ctx.Response.Close();
    }

    // Crea una risposta autenticata: il campo ciphertext contiene nonce (12 byte) seguito dai dati cifrati.
    static void Reply(HttpListenerContext ctx, int code, string sid, byte[] chiave, JsonNode msg)
    {
        // Serializza il messaggio e prepara nonce, spazio per i dati cifrati e tag di autenticazione.
        byte[] chiaro = Encoding.UTF8.GetBytes(msg.ToJsonString());
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] cifrato = new byte[chiaro.Length];
        byte[] tag = new byte[16];

        // AES-GCM cifra il messaggio e calcola il tag che ne verifica l'integrita'.
        using AesGcm aes = new AesGcm(chiave, 16);
        aes.Encrypt(nonce, chiaro, cifrato, tag);

        // Inserisce nonce e dati cifrati nello stesso campo e codifica i byte in Base64 per il JSON.
        JsonObject busta = new JsonObject
        {
            ["session_id"] = sid,
            ["ciphertext"] = Convert.ToBase64String(nonce.Concat(cifrato).ToArray()),
            ["tag"] = Convert.ToBase64String(tag)
        };
        Send(ctx, code, busta.ToJsonString());
    }

    static BigInteger Hex(string s)
    {
        // Lo zero iniziale evita che il primo nibble venga interpretato come segno negativo.
        return BigInteger.Parse("0" + s, NumberStyles.HexNumber);
    }
}