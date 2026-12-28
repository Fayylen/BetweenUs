package local.phoneupload;

import android.app.*;
import android.os.*;
import android.content.*;
import android.database.Cursor;
import android.net.Uri;
import android.provider.OpenableColumns;
import android.graphics.Color;
import android.view.*;
import android.widget.*;
import android.security.keystore.*;
import org.json.JSONObject;
import javax.net.ssl.*;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.*;
import java.util.*;
import java.util.concurrent.*;

public class MainActivity extends Activity {
    final ExecutorService worker=Executors.newSingleThreadExecutor();
    TextView status,server; EditText address; ProgressBar progress;
    Button pair,check,send; volatile boolean busy=false,cancel=false;
    volatile HttpsURLConnection active; JSONObject config;
    int ink=Color.rgb(24,36,49),blue=Color.rgb(30,95,211);
    @Override public void onCreate(Bundle b){super.onCreate(b);
        LinearLayout page=new LinearLayout(this);page.setOrientation(1);page.setPadding(28,20,28,20);page.setBackgroundColor(Color.rgb(245,248,252));
        page.setOnApplyWindowInsetsListener((v,insets)->{v.setPadding(28,insets.getSystemWindowInsetTop()+20,28,insets.getSystemWindowInsetBottom()+20);return insets;});
        setContentView(page);
        TextView title=new TextView(this);title.setText("Phone Direct");title.setTextSize(32);title.setTextColor(ink);page.addView(title);
        TextView sub=new TextView(this);sub.setText("Фото и видео прямо на ваш компьютер\nHTTPS • проверка сертификата • без облака");sub.setTextSize(15);sub.setPadding(0,12,0,24);page.addView(sub);
        server=new TextView(this);page.addView(server);
        pair=button(page,"1. Импортировать настройки сервера",()->pick(10,"application/json",null));
        address=new EditText(this);address.setSingleLine(true);address.setHint("IP или домен сервера (без https://)");address.setInputType(1);page.addView(address);
        TextView hint=new TextView(this);hint.setText("Дома можно указать локальный IP компьютера. Снаружи — публичный IP. Сертификат и ключ остаются прежними.");hint.setTextSize(12);page.addView(hint);
        check=button(page,"2. Проверить соединение",()->runTask(false,null));
        send=button(page,"3. Выбрать фото / видео",()->pick(11,"*/*",new String[]{"image/*","video/*"}));
        button(page,"Отменить передачу",()->{cancel=true;HttpsURLConnection c=active;if(c!=null)c.disconnect();});
        progress=new ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);progress.setMax(1000);page.addView(progress,new LinearLayout.LayoutParams(-1,18));
        status=new TextView(this);status.setPadding(0,20,0,0);status.setTextSize(15);page.addView(status);
        TextView footer=new TextView(this);footer.setText("Оставляйте приложение открытым во время передачи. При обрыве отправьте файл заново. Полученные файлы сохраняются на ПК без шифрования диска.");footer.setTextSize(12);footer.setPadding(0,24,0,0);page.addView(footer);
        try{String stored=load();if(stored!=null)config=new JSONObject(stored);}catch(Exception e){status.setText("Импортируйте настройки заново.");}
        refresh();
    }
    Button button(LinearLayout p,String text,Runnable action){Button b=new Button(this);b.setText(text);b.setAllCaps(false);b.setTextColor(blue);p.addView(b,new LinearLayout.LayoutParams(-1,-2));b.setOnClickListener(v->action.run());return b;}
    void refresh(){server.setText(config==null?"Сервер не подключён":"Сервер: "+config.optString("host")+":"+config.optInt("port"));if(config!=null)address.setText(config.optString("host"));}
    void pick(int code,String type,String[] types){if(busy)return;Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT);i.setType(type);i.addCategory(Intent.CATEGORY_OPENABLE);if(types!=null){i.putExtra(Intent.EXTRA_MIME_TYPES,types);i.putExtra(Intent.EXTRA_ALLOW_MULTIPLE,true);}startActivityForResult(i,code);}
    @Override protected void onActivityResult(int request,int result,Intent data){super.onActivityResult(request,result,data);if(result!=RESULT_OK||data==null)return;
        if(request==10){try(InputStream in=getContentResolver().openInputStream(data.getData())){byte[] bytes=readLimited(in,16385);if(bytes.length>16384)throw new Exception("Слишком большой файл настроек");JSONObject next=new JSONObject(new String(bytes,StandardCharsets.UTF_8));validate(next);save(next.toString());config=next;refresh();status.setText("Настройки импортированы. Можно проверить соединение.");}catch(Exception e){status.setText("Ошибка импорта: "+e.getMessage());}}
        if(request==11){ArrayList<Uri> uris=new ArrayList<>();if(data.getClipData()!=null){for(int j=0;j<data.getClipData().getItemCount();j++)uris.add(data.getClipData().getItemAt(j).getUri());}else if(data.getData()!=null)uris.add(data.getData());runTask(true,uris);}
    }
    void validate(JSONObject j)throws Exception{if(j.getInt("version")!=1||!j.getString("pin").matches("[0-9A-Fa-f]{64}")||!j.getString("token").matches("[0-9A-Fa-f]{64}")||j.getInt("port")<1024||j.getInt("port")>65535)throw new Exception("Неверные настройки");validateHost(j.getString("host"));}
    void validateHost(String h)throws Exception{if(!h.matches("[A-Za-z0-9.:-]+"))throw new Exception("Укажите только IP или домен");}
    void runTask(boolean upload,ArrayList<Uri> uris){if(busy)return;if(config==null){status.setText("Сначала импортируйте настройки сервера.");return;}
        final JSONObject cfg;try{cfg=new JSONObject(config.toString());String host=address.getText().toString().trim();validateHost(host);cfg.put("host",host);save(cfg.toString());config=cfg;}catch(Exception e){status.setText(e.getMessage());return;}
        busy=true;cancel=false;pair.setEnabled(false);check.setEnabled(false);send.setEnabled(false);address.setEnabled(false);getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);status.setText("Подключение…");progress.setProgress(0);
        worker.execute(()->{try{if(upload){int i=0;for(Uri u:uris){if(cancel)throw new IOException("Отменено");upload(cfg,u,++i,uris.size());}show("Готово: файлов отправлено "+uris.size());}else{HttpsURLConnection c=connect(cfg,"/api/health");try{int code=c.getResponseCode();if(code!=200)throw new IOException("HTTP "+code);show("Соединение установлено. Сертификат и ключ подтверждены.");}finally{c.disconnect();active=null;}}}catch(Exception e){show(cancel?"Передача отменена. Для повтора выберите файл заново.":"Ошибка: "+e.getMessage()+"\nПроверьте адрес, сервер, порт и подключение.");}finally{runOnUiThread(()->{busy=false;pair.setEnabled(true);check.setEnabled(true);send.setEnabled(true);address.setEnabled(true);getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);});}});
    }
    HttpsURLConnection connect(JSONObject cfg,String path)throws Exception{
        final byte[] pin=hex(cfg.getString("pin"));
        X509TrustManager trust=new X509TrustManager(){public java.security.cert.X509Certificate[] getAcceptedIssuers(){return new java.security.cert.X509Certificate[0];}public void checkClientTrusted(java.security.cert.X509Certificate[] c,String a)throws CertificateException{throw new CertificateException("Unsupported");}public void checkServerTrusted(java.security.cert.X509Certificate[] chain,String a)throws CertificateException{try{if(chain.length==0||!MessageDigest.isEqual(pin,MessageDigest.getInstance("SHA-256").digest(chain[0].getEncoded())))throw new CertificateException("Сертификат сервера не совпадает");chain[0].checkValidity();}catch(GeneralSecurityException e){throw new CertificateException(e);}}};
        SSLContext ssl=SSLContext.getInstance("TLS");ssl.init(null,new TrustManager[]{trust},new SecureRandom());
        String host=cfg.getString("host");if(host.contains(":"))host="["+host+"]";
        HttpsURLConnection c=(HttpsURLConnection)new URL("https://"+host+":"+cfg.getInt("port")+path).openConnection();
        c.setSSLSocketFactory(ssl.getSocketFactory());
        // Identity is the exact certificate paired over USB, independent of changing IP.
        c.setHostnameVerifier((hostname,session)->{try{return MessageDigest.isEqual(pin,MessageDigest.getInstance("SHA-256").digest(session.getPeerCertificates()[0].getEncoded()));}catch(Exception e){return false;}});
        c.setInstanceFollowRedirects(false);c.setConnectTimeout(20000);c.setReadTimeout(120000);c.setRequestProperty("Authorization","Bearer "+cfg.getString("token"));active=c;return c;
    }
    void upload(JSONObject cfg,Uri uri,int index,int total)throws Exception{
        String name="media";long size=-1;
        try(Cursor cur=getContentResolver().query(uri,new String[]{OpenableColumns.DISPLAY_NAME,OpenableColumns.SIZE},null,null,null)){if(cur!=null&&cur.moveToFirst()){name=cur.getString(0);if(!cur.isNull(1))size=cur.getLong(1);}}
        final String label=index+"/"+total+" · "+name;final long length=size;
        HttpsURLConnection c=connect(cfg,"/api/upload?name="+URLEncoder.encode(name,"UTF-8"));c.setRequestMethod("POST");c.setDoOutput(true);c.setRequestProperty("Content-Type","application/octet-stream");
        if(size>=0)c.setFixedLengthStreamingMode(size);else c.setChunkedStreamingMode(256*1024);
        MessageDigest hash=MessageDigest.getInstance("SHA-256");long sent=0,last=0;
        try{
            try(InputStream in=getContentResolver().openInputStream(uri);OutputStream out=c.getOutputStream()){
                byte[] buf=new byte[256*1024];int n;while((n=in.read(buf))!=-1){if(cancel)throw new IOException("Отменено");out.write(buf,0,n);hash.update(buf,0,n);sent+=n;if(System.currentTimeMillis()-last>200){last=System.currentTimeMillis();final long done=sent;runOnUiThread(()->{status.setText(label+"\n"+(done/1048576)+" МБ отправлено");progress.setProgress(length>0?(int)(done*1000/length):0);});}}
            }
            int code=c.getResponseCode();if(code!=200)throw new IOException("HTTP "+code);
            String body;try(InputStream response=c.getInputStream()){body=new String(readLimited(response,16384),StandardCharsets.UTF_8);}
            JSONObject reply=new JSONObject(body);if(reply.getLong("bytes")!=sent||!MessageDigest.isEqual(hash.digest(),hex(reply.getString("sha256"))))throw new IOException("Подтверждение файла не совпадает");
            runOnUiThread(()->progress.setProgress(1000));
        }finally{c.disconnect();active=null;}
    }
    byte[] readLimited(InputStream in,int max)throws IOException{ByteArrayOutputStream out=new ByteArrayOutputStream();byte[] buffer=new byte[4096];int n;while(out.size()<max&&(n=in.read(buffer,0,Math.min(buffer.length,max-out.size())))!=-1)out.write(buffer,0,n);return out.toByteArray();}
    void show(String text){runOnUiThread(()->status.setText(text));}
    byte[] hex(String s){byte[] b=new byte[s.length()/2];for(int i=0;i<b.length;i++)b[i]=(byte)Integer.parseInt(s.substring(i*2,i*2+2),16);return b;}
    SecretKey key()throws Exception{KeyStore store=KeyStore.getInstance("AndroidKeyStore");store.load(null);if(!store.containsAlias("phone-direct")){KeyGenerator g=KeyGenerator.getInstance("AES","AndroidKeyStore");g.init(new KeyGenParameterSpec.Builder("phone-direct",KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());g.generateKey();}return (SecretKey)store.getKey("phone-direct",null);}
    void save(String s)throws Exception{Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.ENCRYPT_MODE,key());String data=android.util.Base64.encodeToString(c.getIV(),2)+":"+android.util.Base64.encodeToString(c.doFinal(s.getBytes(StandardCharsets.UTF_8)),2);if(!getSharedPreferences("secure",0).edit().putString("config",data).commit())throw new IOException("Не удалось сохранить настройки");}
    String load()throws Exception{String data=getSharedPreferences("secure",0).getString("config",null);if(data==null)return null;String[] parts=data.split(":");Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.DECRYPT_MODE,key(),new GCMParameterSpec(128,android.util.Base64.decode(parts[0],2)));return new String(c.doFinal(android.util.Base64.decode(parts[1],2)),StandardCharsets.UTF_8);}
}
