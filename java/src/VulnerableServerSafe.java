import java.io.*;
import java.net.*;

public class VulnerableServerSafe {
    public static void main(String[] args) throws Exception {
        int port = 8080;
        ServerSocket server = new ServerSocket(port);
        System.out.println("[*] Safe placeholder TCP server listening on " + port);
        while (true) {
            try (Socket client = server.accept();
                 BufferedReader in = new BufferedReader(new InputStreamReader(client.getInputStream()));
                 BufferedWriter out = new BufferedWriter(new OutputStreamWriter(client.getOutputStream()))) {
                out.write("Welcome to safe placeholder server\n");
                out.flush();
                String line = in.readLine();
                if (line == null) continue;
                String decoded = line;
                try {
                    byte[] b = java.util.Base64.getDecoder().decode(line);
                    decoded = new String(b);
                } catch (IllegalArgumentException e) {}
                if (decoded.contains("SHOW_FLAG")) {
                    out.write("FLAG: hackcubes{d3s3r1al1z3_th3_w0rld_4nd_pwn_1t_4ll}\n");
                } else {
                    out.write("OK: received payload (no flag)\n");
                }
                out.flush();
            } catch (Exception e) {
                System.err.println("Client handler error: " + e.getMessage());
            }
        }
    }
}
