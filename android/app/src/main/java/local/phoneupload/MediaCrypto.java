package local.phoneupload;
import java.io.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.Arrays;
import javax.crypto.*;
import javax.crypto.spec.*;
import org.json.JSONObject;
final class MediaCrypto {
 static final int CHUNK=1024*1024;
 interface Progress{void update(long bytes)throws IOException;}
 static byte[] random(int n){byte[] b=new byte[n];new SecureRandom().nextBytes(b);return b;}
 static byte[] aad(byte[] h,long i,int t){return ByteBuffer.allocate(29).put(h).putLong(i).put((byte)t).array();}
 static void frame(DataOutputStream out,byte[] h,long i,int t,byte[] plain,int n,byte[] key)throws Exception{byte[] iv=random(12);Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.ENCRYPT_MODE,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,iv));c.updateAAD(aad(h,i,t));byte[] e=c.doFinal(plain,0,n);out.writeByte(t);out.writeInt(e.length);out.write(iv);out.write(e);}
 static void encrypt(InputStream source,OutputStream dest,JSONObject meta,byte[] key,Progress progress)throws Exception{
  byte[] h=ByteBuffer.allocate(20).put(new byte[]{80,68,50,70}).put(random(16)).array();DataOutputStream out=new DataOutputStream(dest);out.write(h);byte[] json=meta.toString().getBytes(StandardCharsets.UTF_8);if(json.length>16384)throw new IOException("Metadata too long");frame(out,h,0,2,json,json.length,key);byte[] b=new byte[CHUNK];long i=1,total=0;int n;while((n=source.read(b))!=-1){if(n==0)continue;frame(out,h,i++,0,b,n,key);total+=n;progress.update(total);}frame(out,h,i,1,new byte[0],0,key);out.flush();
 }
 static JSONObject decrypt(InputStream source,OutputStream dest,byte[] key,Progress progress)throws Exception{
  DataInputStream in=new DataInputStream(source);byte[] h=new byte[20];in.readFully(h);if(!Arrays.equals(Arrays.copyOf(h,4),new byte[]{80,68,50,70}))throw new IOException("Неверный формат файла");long i=0,total=0;JSONObject meta=null;
  while(true){int t=in.readUnsignedByte(),n=in.readInt();if(n<16||n>CHUNK+16||t>2||(i==0&&t!=2)||(i>0&&t==2))throw new IOException("Неверный блок файла");if(t==2&&n>16400)throw new IOException("Metadata too long");byte[] iv=new byte[12],e=new byte[n];in.readFully(iv);in.readFully(e);Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.DECRYPT_MODE,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,iv));c.updateAAD(aad(h,i++,t));byte[] p=c.doFinal(e);
   if(t==2){meta=new JSONObject(new String(p,StandardCharsets.UTF_8));String mime=meta.getString("mime");if(!mime.startsWith("image/")&&!mime.startsWith("video/"))throw new IOException("Только фото и видео");}
   else if(t==0){dest.write(p);total+=p.length;progress.update(total);}else{if(p.length!=0||in.read()!=-1)throw new IOException("Неверное окончание файла");if(meta==null)throw new IOException("Missing metadata");dest.flush();return meta;}
  }
 }
}
