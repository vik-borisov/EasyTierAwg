package org.easytier.tools.probe;

import android.app.Activity;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.DnsResolver;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Process;
import android.util.AtomicFile;
import android.util.Log;
import org.json.JSONArray;
import org.json.JSONObject;

import java.io.DataInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/** Observes the ordinary network, resolver and sockets assigned to this package's UID. */
public final class ProbeActivity extends Activity {
    private static final int TIMEOUT_MS = 3500;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        Intent args = getIntent();
        String id = args.getStringExtra("id");
        String ip = args.getStringExtra("ip");
        String host = args.getStringExtra("host");
        String marker = args.getStringExtra("marker");
        int port = args.getIntExtra("port", 0);
        if (id == null || !id.matches("[A-Za-z0-9_-]{1,48}") ||
                ip == null || !android.net.InetAddresses.isNumericAddress(ip) ||
                host == null || !host.matches("[A-Za-z0-9.-]{1,253}") ||
                marker == null || !marker.matches("[A-Za-z0-9_-]{1,80}") ||
                port < 1 || port > 65535) {
            finish();
            return;
        }
        new Thread(() -> {
            try {
                JSONObject result = new JSONObject();
                result.put("id", id).put("package", getPackageName()).put("uid", Process.myUid());
                result.put("ip", ip).put("host", host).put("port", port);
                result.put("network", networkInfo());
                result.put("tcpByIp", tcp(ip, port, marker));
                result.put("dnsA", resolve(host));
                result.put("tcpByName", tcp(host, port, marker));
                save(id, result);
            } catch (Exception e) {
                Log.e("EasyTierUidProbe", "Failed to write diagnostic result", e);
            } finally {
                runOnUiThread(this::finish);
            }
        }, "uid-probe").start();
    }

    private JSONObject networkInfo() throws Exception {
        JSONObject result = new JSONObject();
        ConnectivityManager manager = getSystemService(ConnectivityManager.class);
        Network network = manager.getActiveNetwork();
        if (network == null) return result.put("connected", false);
        result.put("connected", true);
        NetworkCapabilities caps = manager.getNetworkCapabilities(network);
        if (caps != null) result.put("vpn", caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN));
        LinkProperties link = manager.getLinkProperties(network);
        if (link != null) {
            result.put("iface", link.getInterfaceName());
            JSONArray servers = new JSONArray();
            for (InetAddress address : link.getDnsServers()) servers.put(address.getHostAddress());
            result.put("dnsServers", servers);
            JSONArray routes = new JSONArray();
            for (RouteInfo route : link.getRoutes()) routes.put(route.getDestination().toString());
            result.put("routes", routes);
        }
        return result;
    }

    private static JSONObject resolve(String host) throws Exception {
        JSONObject result = new JSONObject().put("uncached", true);
        CancellationSignal cancel = new CancellationSignal();
        CompletableFuture<List<InetAddress>> answer = new CompletableFuture<>();
        try {
            DnsResolver.getInstance().query(null, host, DnsResolver.TYPE_A,
                    DnsResolver.FLAG_NO_CACHE_LOOKUP | DnsResolver.FLAG_NO_CACHE_STORE,
                    Runnable::run, cancel, new DnsResolver.Callback<List<InetAddress>>() {
                        @Override public void onAnswer(List<InetAddress> values, int rcode) {
                            if (rcode == 0) answer.complete(values);
                            else answer.completeExceptionally(new Exception("DNS rcode " + rcode));
                        }
                        @Override public void onError(DnsResolver.DnsException error) {
                            answer.completeExceptionally(error);
                        }
                    });
            JSONArray ips = new JSONArray();
            for (InetAddress value : answer.get(TIMEOUT_MS, TimeUnit.MILLISECONDS)) ips.put(value.getHostAddress());
            result.put("answers", ips);
        } catch (Exception e) {
            result.put("error", e.toString());
        } finally {
            cancel.cancel();
        }
        return result;
    }

    private static JSONObject tcp(String host, int port, String marker) throws Exception {
        JSONObject result = new JSONObject().put("connected", false).put("markerMatch", false);
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), TIMEOUT_MS);
            socket.setSoTimeout(TIMEOUT_MS);
            result.put("connected", true).put("remote", socket.getInetAddress().getHostAddress());
            socket.getOutputStream().write("EasyTier probe\n".getBytes(StandardCharsets.US_ASCII));
            byte[] expected = (marker + "\n").getBytes(StandardCharsets.US_ASCII);
            byte[] response = new byte[expected.length];
            new DataInputStream(socket.getInputStream()).readFully(response);
            result.put("markerMatch", Arrays.equals(response, expected));
        } catch (Exception e) {
            result.put("error", e.getClass().getSimpleName());
        }
        return result;
    }

    private void save(String id, JSONObject result) throws Exception {
        AtomicFile file = new AtomicFile(new File(getFilesDir(), id + ".json"));
        FileOutputStream stream = file.startWrite();
        try {
            stream.write(result.toString().getBytes(StandardCharsets.UTF_8));
            file.finishWrite(stream);
        } catch (Exception e) {
            file.failWrite(stream);
            throw e;
        }
    }
}
