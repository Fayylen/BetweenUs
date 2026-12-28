package local.phoneupload;
import android.graphics.*;
import androidx.exifinterface.media.ExifInterface;
import java.io.*;

final class MediaImages {
 static Matrix orientation(int value){Matrix m=new Matrix();switch(value){
  case ExifInterface.ORIENTATION_FLIP_HORIZONTAL:m.setScale(-1,1);break;
  case ExifInterface.ORIENTATION_ROTATE_180:m.setRotate(180);break;
  case ExifInterface.ORIENTATION_FLIP_VERTICAL:m.setScale(1,-1);break;
  case ExifInterface.ORIENTATION_TRANSPOSE:m.setRotate(90);m.postScale(-1,1);break;
  case ExifInterface.ORIENTATION_ROTATE_90:m.setRotate(90);break;
  case ExifInterface.ORIENTATION_TRANSVERSE:m.setRotate(270);m.postScale(-1,1);break;
  case ExifInterface.ORIENTATION_ROTATE_270:m.setRotate(270);break;
 }return m;}
 static Bitmap decode(File file,int maxSide)throws IOException{
  BitmapFactory.Options opts=new BitmapFactory.Options();opts.inJustDecodeBounds=true;BitmapFactory.decodeFile(file.getAbsolutePath(),opts);
  if(opts.outWidth<=0||opts.outHeight<=0)throw new IOException("Не удалось прочитать изображение");
  int sample=1;while(Math.max(opts.outWidth,opts.outHeight)/(sample*2)>=maxSide)sample*=2;
  opts.inSampleSize=sample;opts.inJustDecodeBounds=false;Bitmap raw=BitmapFactory.decodeFile(file.getAbsolutePath(),opts);if(raw==null)throw new IOException("Не удалось открыть изображение");
  int value=new ExifInterface(file.getAbsolutePath()).getAttributeInt(ExifInterface.TAG_ORIENTATION,ExifInterface.ORIENTATION_NORMAL);Matrix matrix=orientation(value);
  if(matrix.isIdentity())return raw;Bitmap upright=Bitmap.createBitmap(raw,0,0,raw.getWidth(),raw.getHeight(),matrix,true);if(upright!=raw)raw.recycle();return upright;
 }
}
