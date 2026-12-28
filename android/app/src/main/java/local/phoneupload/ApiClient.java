package local.phoneupload;
import org.json.JSONObject;
import javax.net.ssl.*;
import java.security.*;
import java.security.cert.*;
import java.net.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
final class ApiClient {
 static volatile long nextRequestAt=0;
 static int status(HttpsURLConnection c)throws IOException{int code=c.getResponseCode();if(code==429){int seconds=5;try{seconds=Integer.parseInt(c.getHeaderField("Retry-After"));}catch(Exception ignored){}nextRequestAt=android.os.SystemClock.elapsedRealtime()+Math.max(1,Math.min(seconds,120))*1000L;}return code;}
 static byte[] hex(String s){byte[] b=new byte[s.length()/2];for(int i=0;i<b.length;i++)b[i]=(byte)Integer.parseInt(s.substring(i*2,i*2+2),16);return b;}
 static HttpsURLConnection connect(JSONObject cfg,String path)throws Exception{
  if(android.os.SystemClock.elapsedRealtime()<nextRequestAt)throw new IOException("HTTP 429: wait before retry");
  final byte[] pin=hex(cfg.getString("pin"));X509TrustManager trust=new X509TrustManager(){public X509Certificate[] getAcceptedIssuers(){return new X509Certificate[0];}public void checkClientTrusted(X509Certificate[] c,String a)throws CertificateException{throw new CertificateException("Unsupported");}public void checkServerTrusted(X509Certificate[] chain,String a)throws CertificateException{try{if(chain.length==0||!MessageDigest.isEqual(pin,MessageDigest.getInstance("SHA-256").digest(chain[0].getEncoded())))throw new CertificateException("Сертификат сервера не совпадает");chain[0].checkValidity();}catch(GeneralSecurityException e){throw new CertificateException(e);}}};
  if(!cfg.has("clientPfx")||!cfg.has("clientPassword"))throw new SSLException("Client certificate missing; install updated APK");
  char[] password=cfg.getString("clientPassword").toCharArray();KeyStore client=KeyStore.getInstance("PKCS12");client.load(new ByteArrayInputStream(android.util.Base64.decode(cfg.getString("clientPfx"),2)),password);
  String found=null;java.util.Enumeration<String> aliases=client.aliases();while(aliases.hasMoreElements()){String alias=aliases.nextElement();if(client.isKeyEntry(alias)){found=alias;break;}}
  if(found==null)throw new SSLException("Client identity has no private key");final String alias=found;final PrivateKey privateKey=(PrivateKey)client.getKey(alias,password);final X509Certificate[] chain=java.util.Arrays.copyOf(client.getCertificateChain(alias),client.getCertificateChain(alias).length,X509Certificate[].class);java.util.Arrays.fill(password,'\0');
  chain[0].checkValidity();if(!MessageDigest.isEqual(MessageDigest.getInstance("SHA-256").digest(chain[0].getEncoded()),hex(cfg.getString("clientFingerprint"))))throw new SSLException("Client identity fingerprint mismatch");
  // Exact server-side certificate pins are the trust anchor, so a self-signed leaf is intentional.
  X509ExtendedKeyManager identity=new X509ExtendedKeyManager(){
   boolean supports(String[] types){if(types!=null)for(String t:types)if(t.equals("RSA")||t.equals("RSASSA-PSS"))return true;return false;}
   public String chooseClientAlias(String[] types,Principal[] issuers,java.net.Socket socket){return supports(types)?alias:null;}
   public String chooseEngineClientAlias(String[] types,Principal[] issuers,SSLEngine engine){return supports(types)?alias:null;}
   public String[] getClientAliases(String type,Principal[] issuers){return supports(new String[]{type})?new String[]{alias}:null;}
   public X509Certificate[] getCertificateChain(String a){return alias.equals(a)?chain:null;}
   public PrivateKey getPrivateKey(String a){return alias.equals(a)?privateKey:null;}
   public String chooseServerAlias(String type,Principal[] issuers,java.net.Socket socket){return null;}
   public String[] getServerAliases(String type,Principal[] issuers){return null;}
  };
  SSLContext ssl=SSLContext.getInstance("TLS");ssl.init(new KeyManager[]{identity},new TrustManager[]{trust},new SecureRandom());String host=cfg.getString("host");if(host.contains(":"))host="["+host+"]";HttpsURLConnection c=(HttpsURLConnection)new URL("https://"+host+":"+cfg.getInt("port")+path).openConnection();c.setSSLSocketFactory(ssl.getSocketFactory());c.setHostnameVerifier((hostname,session)->{try{return MessageDigest.isEqual(pin,MessageDigest.getInstance("SHA-256").digest(session.getPeerCertificates()[0].getEncoded()));}catch(Exception e){return false;}});c.setInstanceFollowRedirects(false);c.setConnectTimeout(15000);c.setReadTimeout(120000);c.setRequestProperty("Authorization","Bearer "+cfg.getString("token"));return c;
 }
 static byte[] read(InputStream in,int max)throws IOException{ByteArrayOutputStream out=new ByteArrayOutputStream();byte[] b=new byte[4096];int n;while(out.size()<max&&(n=in.read(b,0,Math.min(b.length,max-out.size())))!=-1)out.write(b,0,n);return out.toByteArray();}
 static JSONObject json(JSONObject cfg,String method,String path)throws Exception{HttpsURLConnection c=connect(cfg,path);try{c.setRequestMethod(method);int code=status(c);if(code!=200)throw new IOException("HTTP "+code);try(InputStream in=c.getInputStream()){return new JSONObject(new String(read(in,65536),StandardCharsets.UTF_8));}}finally{c.disconnect();}}
}
