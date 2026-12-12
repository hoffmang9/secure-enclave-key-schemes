package org.example.keystoreprobe;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

import java.util.concurrent.atomic.AtomicBoolean;

public class MainActivity extends Activity {
    static final AtomicBoolean started = new AtomicBoolean(false);

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        TextView tv = new TextView(this);
        tv.setText("KeystoreProbe running... see logcat tag KeystoreProbe");
        setContentView(tv);
        if (started.compareAndSet(false, true)) {
            new Thread(new Runnable() {
                public void run() {
                    new ProbeRunner(MainActivity.this).runAll();
                }
            }).start();
        }
    }
}
